package channel

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// ListChannels returns the actor-visible channels from one immutable
// StateVersion using keyset pagination ordered by (position ASC, id ASC).
func (s *Service) ListChannels(actorID int64, parentGroupID *int64, cursorPos, cursorID int64, hasCursor bool, limit int64) (api.Page[realtime.SnapshotChannel], error) {
	version, err := s.currentVersion()
	if err != nil {
		return api.Page[realtime.SnapshotChannel]{}, err
	}
	if _, exists := version.User(actorID); !exists {
		return api.Page[realtime.SnapshotChannel]{}, ErrPermissionRequired
	}
	if parentGroupID != nil {
		if _, exists := version.Group(*parentGroupID); !exists || !s.visibility.CanSeeGroup(actorID, *parentGroupID, version) {
			return api.Page[realtime.SnapshotChannel]{}, ErrParentNotFound
		}
	}
	visible := make([]realtime.Channel, 0)
	for _, ch := range version.Channels() {
		if parentGroupID != nil && (ch.GroupID == nil || *ch.GroupID != *parentGroupID) {
			continue
		}
		if s.visibility.CanAccessChannel(actorID, ch.ID, version) {
			visible = append(visible, ch)
		}
	}
	total := int64(len(visible))
	items := make([]realtime.SnapshotChannel, 0)
	var nextCursor string
	for _, ch := range visible {
		if hasCursor && !afterPositionCursor(ch.Position, ch.ID, cursorPos, cursorID) {
			continue
		}
		if int64(len(items)) == limit {
			last := items[len(items)-1]
			lastID, _ := strconv.ParseInt(last.ID, 10, 64)
			nextCursor = api.EncodePositionCursor(last.Position, lastID)
			break
		}
		items = append(items, snapshotChannel(ch))
	}
	return api.NewPage(items, nextCursor, total), nil
}

// GetChannel returns one actor-accessible channel and its strong entity ETag
// from a single immutable StateVersion. Missing and inaccessible channels share
// the target-not-found result.
func (s *Service) GetChannel(actorID, channelID int64) (realtime.SnapshotChannel, string, error) {
	version, err := s.currentVersion()
	if err != nil {
		return realtime.SnapshotChannel{}, "", err
	}
	if _, exists := version.User(actorID); !exists {
		return realtime.SnapshotChannel{}, "", ErrPermissionRequired
	}
	channel, exists := version.Channel(channelID)
	if !exists || !s.visibility.CanAccessChannel(actorID, channelID, version) {
		return realtime.SnapshotChannel{}, "", ErrTargetNotFound
	}
	etag, err := realtime.NumericEntityETag("channel", channel.ID, channel.Version)
	if err != nil {
		return realtime.SnapshotChannel{}, "", err
	}
	return snapshotChannel(channel), etag, nil
}

// UpdateChannel applies a mutable channel PATCH after exact-scope
// authorization and ETag comparison inside the sequencer. Moving an inherited
// channel freezes its prior effective configuration before changing parents.
func (s *Service) UpdateChannel(ctx context.Context, actorID, channelID int64, expectedETag string, input UpdateChannelInput) (realtime.SnapshotChannel, StateCommand, error) {
	gateTarget := voiceGateTarget{}
	if input.GroupIDSet || input.Visibility != nil {
		gateTarget = voiceGateTarget{kind: voiceGateChannel, id: channelID}
	}
	result, err := s.runMutationWithVoiceGate(ctx, actorID, gateTarget, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusOK, value.channel, store.IdempotencyHeaders{ETag: value.channel.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		channel, decision, err := s.authorizeChannelTarget(commandCtx, actorID, channelID, rbac.PermChannelManage, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("channel", channel.ID, channel.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}

		groupID := channel.GroupID
		if input.GroupIDSet {
			groupID = input.GroupID
		}
		moved := input.GroupIDSet && !sameOptionalID(channel.GroupID, groupID)
		if moved {
			destinationScope := realtime.Scope{Type: "server"}
			if groupID != nil {
				if _, exists := version.Group(*groupID); !exists || !s.visibility.CanSeeGroup(actorID, *groupID, version) {
					return mutationValue{}, ErrParentNotFound
				}
				destinationScope = realtime.Scope{Type: "group", ID: *groupID}
			}
			destination, err := s.authorize(commandCtx, actorID, destinationScope, rbac.PermChannelCreate, version)
			if err != nil {
				return mutationValue{}, err
			}
			if groupID != nil && !destination.Visible {
				return mutationValue{}, ErrParentNotFound
			}
			if !destination.Allow {
				return mutationValue{}, ErrPermissionRequired
			}
		}

		name := channel.Name
		if input.Name != nil {
			name = *input.Name
		}
		visibility := channel.Visibility
		if input.Visibility != nil {
			visibility = *input.Visibility
		}
		capacity := channel.Capacity
		if input.Capacity != nil {
			capacity = *input.Capacity
		}
		if capacity < 1 || capacity > defaultChannelCapacity {
			return mutationValue{}, ErrInvalidChannelState
		}
		if capacity < channel.Capacity && capacity < activeChannelMembers(channel.ID, version) {
			return mutationValue{}, ErrInvalidChannelState
		}
		position := channel.Position
		if input.Position != nil {
			position = *input.Position
		}
		pinned := channel.Pinned
		if input.Pinned != nil {
			pinned = *input.Pinned
		}
		if !moved && name == channel.Name && visibility == channel.Visibility && capacity == channel.Capacity && position == channel.Position && pinned == channel.Pinned {
			return mutationValue{channel: snapshotChannel(channel), noop: true}, nil
		}

		if moved {
			if _, local := version.Config(realtime.Scope{Type: "channel", ID: channel.ID}); !local {
				effective, err := effectiveChannelConfig(channel, version)
				if err != nil {
					return mutationValue{}, err
				}
				frozenConfig, err := channelConfigSnapshot(effective.Config)
				if err != nil {
					return mutationValue{}, err
				}
				if _, err := txStores.Configs.Update(commandCtx, store.ConfigScope{Type: "channel", ID: &channel.ID}, frozenConfig); err != nil {
					return mutationValue{}, err
				}
			}
		}
		pinnedValue := int64(0)
		if pinned {
			pinnedValue = 1
		}
		if _, err := txStores.Channels.Update(commandCtx, channel.ID, store.ChannelUpdate{
			GroupID:    groupID,
			Name:       name,
			Visibility: visibility,
			Capacity:   capacity,
			Position:   position,
			Pinned:     pinnedValue,
		}); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updated, ok := candidate.Version().Channel(channel.ID)
		if !ok {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		if moved && !decision.Authority.Owner {
			afterAuthority, err := s.authorizer.Authority(actorID, realtime.Scope{Type: "channel", ID: channel.ID}, candidate.Version())
			if err != nil {
				return mutationValue{}, err
			}
			if grantsNewPermission(decision.Authority.Permissions, afterAuthority.Permissions) {
				return mutationValue{}, ErrPermissionRequired
			}
		}
		events, err := channelUpdatedEvents(updated)
		if err != nil {
			return mutationValue{}, err
		}
		var visibilityUsers []int64
		if moved || updated.Visibility != channel.Visibility {
			visibilityUsers = allVersionUserIDs(candidate.Version())
		}
		if _, err := s.executionReserve(execution, candidate, events, visibilityUsers); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{channel: snapshotChannel(updated)}, nil
	})
	if err != nil {
		return realtime.SnapshotChannel{}, StateCommand{}, err
	}
	return result.value.channel, result.state, nil
}

// DeleteChannel removes one channel after exact-scope authorization and ETag
// comparison. Active voice authorities are conditionally torn down in the
// same StatePublication instead of being rejected or orphaned.
func (s *Service) DeleteChannel(ctx context.Context, actorID, channelID int64, expectedETag string) (StateCommand, error) {
	result, err := s.runMutationWithVoiceGate(ctx, actorID, voiceGateTarget{kind: voiceGateChannel, id: channelID}, func(mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		channel, decision, err := s.authorizeChannelTarget(commandCtx, actorID, channelID, rbac.PermChannelManage, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("channel", channel.ID, channel.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		if (s.voiceManager == nil || s.connections == nil) && activeChannelMembers(channel.ID, version) != 0 {
			// A partial voice runtime cannot safely perform the exact Manager and
			// coordinator teardown, so never delete an occupied channel through it.
			return mutationValue{}, ErrChannelActive
		}
		beforeUsers := visibleChannelUsers(channel.ID, version, s.visibility)
		if err := txStores.Channels.Delete(commandCtx, channel.ID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		events, err := channelDeletedEvents(channel, beforeUsers)
		if err != nil {
			return mutationValue{}, err
		}
		events, err = appendModerationUpdatedEvent(events, realtime.Scope{Type: "channel", ID: channel.ID}, version, candidate, beforeUsers)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, nil); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{}, nil
	})
	if err != nil {
		return StateCommand{}, err
	}
	return result.state, nil
}

// CreateChannel creates one channel after rechecking server or parent-group
// authorization at sequencer dequeue. Temporary and permanent creation use
// distinct permissions and every fixed resource cap is checked in the same
// transaction as the insert.
func (s *Service) CreateChannel(ctx context.Context, actorID int64, input CreateChannelInput) (realtime.SnapshotChannel, StateCommand, error) {
	if input.Capacity < 1 || input.Capacity > defaultChannelCapacity || (input.Temporary && input.Mode != "voice") {
		return realtime.SnapshotChannel{}, StateCommand{}, ErrTemporaryMode
	}
	result, err := s.runMutation(ctx, actorID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusCreated, value.channel, store.IdempotencyHeaders{ETag: value.channel.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		target := realtime.Scope{Type: "server"}
		if input.GroupID != nil {
			if _, exists := version.Group(*input.GroupID); !exists || !s.visibility.CanSeeGroup(actorID, *input.GroupID, version) {
				return mutationValue{}, ErrParentNotFound
			}
			target = realtime.Scope{Type: "group", ID: *input.GroupID}
		}
		permission := rbac.PermChannelCreate
		if input.Temporary {
			permission = rbac.PermChannelCreateTemp
		}
		decision, err := s.authorize(commandCtx, actorID, target, permission, version)
		if err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		count, err := txStores.Channels.Count(commandCtx)
		if err != nil {
			return mutationValue{}, err
		}
		if count >= maxChannels {
			return mutationValue{}, ErrResourceLimit
		}
		if input.Temporary {
			temporaryCount, err := txStores.Channels.CountTemporary(commandCtx)
			if err != nil {
				return mutationValue{}, err
			}
			if temporaryCount >= maxTemporaryChannels {
				return mutationValue{}, ErrResourceLimit
			}
			creatorCount, err := txStores.Channels.CountTemporaryForCreator(commandCtx, &actorID)
			if err != nil {
				return mutationValue{}, err
			}
			if creatorCount >= maxTemporaryChannelsCreator {
				return mutationValue{}, ErrResourceLimit
			}
		}
		temporary := int64(0)
		if input.Temporary {
			temporary = 1
		}
		pinned := int64(0)
		if input.Pinned {
			pinned = 1
		}
		channel, err := txStores.Channels.Create(commandCtx, store.ChannelInput{
			GroupID:    input.GroupID,
			Name:       input.Name,
			Mode:       input.Mode,
			Temporary:  temporary,
			Visibility: input.Visibility,
			Capacity:   input.Capacity,
			Position:   input.Position,
			Pinned:     pinned,
			CreatedBy:  &actorID,
		})
		if err != nil {
			return mutationValue{}, err
		}
		if input.Visibility == "private" && !decision.Authority.Owner {
			if _, err := txStores.Access.AddChannel(commandCtx, channel.ID, store.AccessPrincipal{Type: "user", UserID: &actorID}); err != nil {
				return mutationValue{}, err
			}
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		snapshot, ok := candidate.Version().Channel(channel.ID)
		if !ok {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		var temporarySchedule *realtime.ExpirySchedule
		if input.Temporary {
			schedule, err := candidate.ScheduleTemporaryExpiry(channel.ID, txStores.Channels.Now()+30_000)
			if err != nil {
				return mutationValue{}, err
			}
			temporarySchedule = &schedule
		}
		events, err := channelCreatedEvents(snapshot)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, nil); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{channel: snapshotChannel(snapshot), temporarySchedule: temporarySchedule}, nil
	})
	if err != nil {
		return realtime.SnapshotChannel{}, StateCommand{}, err
	}
	if result.value.temporarySchedule != nil {
		channelID, parseErr := strconv.ParseInt(result.value.channel.ID, 10, 64)
		if parseErr != nil {
			return realtime.SnapshotChannel{}, StateCommand{}, ErrRealtimeUnavailable
		}
		s.scheduleTemporary(channelID, result.value.temporarySchedule)
	}
	return result.value.channel, result.state, nil
}

// activeChannelMembers counts current runtime voice authorities for channelID.
// StateVersion guarantees one authority per user, so this is membership count.
func activeChannelMembers(channelID int64, version *realtime.StateVersion) int64 {
	var count int64
	for _, authority := range version.VoiceAuthorities() {
		if authority.ChannelID == channelID {
			count++
		}
	}
	return count
}

// sameOptionalID compares nullable resource identifiers without retaining the
// caller's pointers.
func sameOptionalID(left, right *int64) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// effectiveChannelConfig resolves a channel's current local, parent, or server
// configuration from one immutable version before a parent move changes it.
func effectiveChannelConfig(channel realtime.Channel, version *realtime.StateVersion) (realtime.PermissionConfig, error) {
	if config, exists := version.Config(realtime.Scope{Type: "channel", ID: channel.ID}); exists {
		return config, nil
	}
	if channel.GroupID != nil {
		if config, exists := version.Config(realtime.Scope{Type: "group", ID: *channel.GroupID}); exists {
			return config, nil
		}
	}
	if config, exists := version.Config(realtime.Scope{Type: "server"}); exists {
		return config, nil
	}
	return realtime.PermissionConfig{}, ErrRealtimeUnavailable
}

// channelConfigSnapshot removes server-only permissions while preserving the
// channel-effective subset of an inherited configuration as a local snapshot.
func channelConfigSnapshot(raw string) (string, error) {
	var grants map[string][]string
	if err := json.Unmarshal([]byte(raw), &grants); err != nil || grants == nil {
		if err != nil {
			return "", err
		}
		return "", ErrRealtimeUnavailable
	}
	frozen := make(map[string][]string, len(grants))
	for roleKey, permissions := range grants {
		allowed := make([]string, 0, len(permissions))
		for _, rawPermission := range permissions {
			if roleKey == "owner" && rawPermission == string(rbac.Wildcard) {
				allowed = append(allowed, rawPermission)
				continue
			}
			if rbac.AllowedAtScope("channel", rbac.Permission(rawPermission)) {
				allowed = append(allowed, rawPermission)
			}
		}
		frozen[roleKey] = allowed
	}
	encoded, err := json.Marshal(frozen)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

// grantsNewPermission reports whether after has a permission absent from
// before. It protects a non-owner channel mover from using parent bindings to
// gain authority through the move itself.
func grantsNewPermission(before, after []rbac.Permission) bool {
	known := make(map[rbac.Permission]struct{}, len(before))
	for _, permission := range before {
		known[permission] = struct{}{}
	}
	for _, permission := range after {
		if _, exists := known[permission]; !exists {
			return true
		}
	}
	return false
}

// visibleChannelUsers returns every current user that can access channelID
// before a deletion. The recipient list remains ring metadata rather than wire
// data.
func visibleChannelUsers(channelID int64, version *realtime.StateVersion, visibility *realtime.VisibilityResolver) []int64 {
	users := make([]int64, 0)
	for _, user := range version.Users() {
		if visibility.CanAccessChannel(user.ID, channelID, version) {
			users = append(users, user.ID)
		}
	}
	return users
}

// channelCreatedEvents builds the canonical event payload from the candidate
// channel that will become visible if and only if the transaction commits.
func channelCreatedEvents(channel realtime.Channel) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(snapshotChannel(channel))
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType: "channel.created",
		Scope:     realtime.Scope{Type: "channel", ID: channel.ID},
		Data:      data,
	}}, nil
}

// channelUpdatedEvents builds the canonical replacement payload from the
// candidate channel that will become visible if and only if the transaction
// commits.
func channelUpdatedEvents(channel realtime.Channel) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(snapshotChannel(channel))
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType: "channel.updated",
		Scope:     realtime.Scope{Type: "channel", ID: channel.ID},
		Data:      data,
	}}, nil
}

// channelDeletedEvents builds the canonical sanitized tombstone for users that
// could access the channel before its deletion.
func channelDeletedEvents(channel realtime.Channel, visibleBeforeUserIDs []int64) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(struct {
		ID string `json:"id"`
	}{
		ID: strconv.FormatInt(channel.ID, 10),
	})
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType:            "channel.deleted",
		Scope:                realtime.Scope{Type: "channel", ID: channel.ID},
		Data:                 data,
		DeliveryPolicy:       realtime.StateDeliveryVisibleBefore,
		VisibleBeforeUserIDs: visibleBeforeUserIDs,
	}}, nil
}

// snapshotChannel converts one immutable channel into the canonical wire
// payload, copying optional group identity before returning it to callers.
func snapshotChannel(channel realtime.Channel) realtime.SnapshotChannel {
	var groupID *string
	if channel.GroupID != nil {
		id := strconv.FormatInt(*channel.GroupID, 10)
		groupID = &id
	}
	etag, _ := realtime.NumericEntityETag("channel", channel.ID, channel.Version)
	return realtime.SnapshotChannel{
		ID:         strconv.FormatInt(channel.ID, 10),
		GroupID:    groupID,
		Name:       channel.Name,
		Mode:       channel.Mode,
		Temporary:  channel.Temporary,
		Visibility: channel.Visibility,
		Capacity:   channel.Capacity,
		Position:   channel.Position,
		Pinned:     channel.Pinned,
		Version:    channel.Version,
		ETag:       etag,
	}
}

// defaultCapacity returns the v1 capacity used when a create request omits it.
func defaultCapacity(capacity *int64) int64 {
	if capacity == nil {
		return defaultChannelCapacity
	}
	return *capacity
}
