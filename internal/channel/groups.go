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

// ListGroups returns the actor-visible groups from one immutable StateVersion
// using keyset pagination ordered by (position ASC, id ASC).
func (s *Service) ListGroups(actorID, cursorPos, cursorID int64, hasCursor bool, limit int64) (api.Page[realtime.SnapshotGroup], error) {
	version, err := s.currentVersion()
	if err != nil {
		return api.Page[realtime.SnapshotGroup]{}, err
	}
	if _, exists := version.User(actorID); !exists {
		return api.Page[realtime.SnapshotGroup]{}, ErrPermissionRequired
	}
	visible := make([]realtime.Group, 0)
	for _, group := range version.Groups() {
		if s.visibility.CanSeeGroup(actorID, group.ID, version) {
			visible = append(visible, group)
		}
	}
	total := int64(len(visible))
	items := make([]realtime.SnapshotGroup, 0)
	var nextCursor string
	for _, group := range visible {
		if hasCursor && !afterPositionCursor(group.Position, group.ID, cursorPos, cursorID) {
			continue
		}
		if int64(len(items)) == limit {
			last := items[len(items)-1]
			lastID, _ := strconv.ParseInt(last.ID, 10, 64)
			nextCursor = api.EncodePositionCursor(last.Position, lastID)
			break
		}
		items = append(items, snapshotGroup(group))
	}
	return api.NewPage(items, nextCursor, total), nil
}

// GetGroup returns one actor-visible group and its strong entity ETag from a
// single immutable StateVersion. Missing and inaccessible groups share the
// target-not-found result.
func (s *Service) GetGroup(actorID, groupID int64) (realtime.SnapshotGroup, string, error) {
	version, err := s.currentVersion()
	if err != nil {
		return realtime.SnapshotGroup{}, "", err
	}
	if _, exists := version.User(actorID); !exists {
		return realtime.SnapshotGroup{}, "", ErrPermissionRequired
	}
	group, exists := version.Group(groupID)
	if !exists || !s.visibility.CanSeeGroup(actorID, groupID, version) {
		return realtime.SnapshotGroup{}, "", ErrTargetNotFound
	}
	etag, err := realtime.NumericEntityETag("group", group.ID, group.Version)
	if err != nil {
		return realtime.SnapshotGroup{}, "", err
	}
	return snapshotGroup(group), etag, nil
}

// UpdateGroup applies a mutable group PATCH after exact-scope authorization and
// ETag comparison inside the sequencer. An unchanged patch is a successful
// no-op that does not advance state.
func (s *Service) UpdateGroup(ctx context.Context, actorID, groupID int64, expectedETag string, input UpdateGroupInput) (realtime.SnapshotGroup, StateCommand, error) {
	gateTarget := voiceGateTarget{}
	if input.Visibility != nil {
		gateTarget = voiceGateTarget{kind: voiceGateGroup, id: groupID}
	}
	result, err := s.runMutationWithVoiceGate(ctx, actorID, gateTarget, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusOK, value.group, store.IdempotencyHeaders{ETag: value.group.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		group, decision, err := s.authorizeGroupTarget(commandCtx, actorID, groupID, rbac.PermGroupManage, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("group", group.ID, group.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}

		name := group.Name
		if input.Name != nil {
			name = *input.Name
		}
		position := group.Position
		if input.Position != nil {
			position = *input.Position
		}
		visibility := group.Visibility
		if input.Visibility != nil {
			visibility = *input.Visibility
		}
		if name == group.Name && position == group.Position && visibility == group.Visibility {
			return mutationValue{group: snapshotGroup(group), noop: true}, nil
		}

		if _, err := txStores.Channels.UpdateGroup(commandCtx, group.ID, name, position, visibility); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updated, ok := candidate.Version().Group(group.ID)
		if !ok {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := groupUpdatedEvents(updated)
		if err != nil {
			return mutationValue{}, err
		}
		var visibilityUsers []int64
		if updated.Visibility != group.Visibility {
			visibilityUsers = allVersionUserIDs(candidate.Version())
		}
		if _, err := s.executionReserve(execution, candidate, events, visibilityUsers); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{group: snapshotGroup(updated)}, nil
	})
	if err != nil {
		return realtime.SnapshotGroup{}, StateCommand{}, err
	}
	return result.value.group, result.state, nil
}

// DeleteGroup removes one empty group after exact-scope authorization and ETag
// comparison inside the sequencer. A group with children is rejected before any
// persistent delete is attempted.
func (s *Service) DeleteGroup(ctx context.Context, actorID, groupID int64, expectedETag string) (StateCommand, error) {
	result, err := s.runMutation(ctx, actorID, func(mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		group, decision, err := s.authorizeGroupTarget(commandCtx, actorID, groupID, rbac.PermGroupManage, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("group", group.ID, group.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		if groupHasChannels(group.ID, version) {
			return mutationValue{}, ErrGroupNotEmpty
		}
		beforeUsers := visibleGroupUsers(group.ID, version, s.visibility)
		if err := txStores.Channels.DeleteGroup(commandCtx, group.ID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		events, err := groupDeletedEvents(group, beforeUsers)
		if err != nil {
			return mutationValue{}, err
		}
		events, err = appendModerationUpdatedEvent(events, realtime.Scope{Type: "group", ID: group.ID}, version, candidate, beforeUsers)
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

// CreateGroup creates one group only after rechecking server-scoped authority
// in the sequencer. Private groups grant their non-owner creator access in the
// same transaction so the newly published resource remains reachable.
func (s *Service) CreateGroup(ctx context.Context, actorID int64, input CreateGroupInput) (realtime.SnapshotGroup, StateCommand, error) {
	result, err := s.runMutation(ctx, actorID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusCreated, value.group, store.IdempotencyHeaders{ETag: value.group.ETag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		decision, err := s.authorize(commandCtx, actorID, realtime.Scope{Type: "server"}, rbac.PermGroupCreate, version)
		if err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		count, err := txStores.Channels.CountGroups(commandCtx)
		if err != nil {
			return mutationValue{}, err
		}
		if count >= maxGroups {
			return mutationValue{}, ErrResourceLimit
		}
		group, err := txStores.Channels.CreateGroup(commandCtx, input.Name, input.Position, input.Visibility)
		if err != nil {
			return mutationValue{}, err
		}
		if input.Visibility == "private" && !decision.Authority.Owner {
			if _, err := txStores.Access.AddGroup(commandCtx, group.ID, store.AccessPrincipal{Type: "user", UserID: &actorID}); err != nil {
				return mutationValue{}, err
			}
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		snapshot, ok := candidate.Version().Group(group.ID)
		if !ok {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := groupCreatedEvents(snapshot)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, nil); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{group: snapshotGroup(snapshot)}, nil
	})
	if err != nil {
		return realtime.SnapshotGroup{}, StateCommand{}, err
	}
	return result.value.group, result.state, nil
}

// groupHasChannels reports whether groupID still owns any persisted channel in
// the immutable state used for the command's precondition checks.
func groupHasChannels(groupID int64, version *realtime.StateVersion) bool {
	for _, channel := range version.Channels() {
		if channel.GroupID != nil && *channel.GroupID == groupID {
			return true
		}
	}
	return false
}

// visibleGroupUsers returns every current user that can see groupID before a
// deletion. The recipient list remains ring metadata rather than wire data.
func visibleGroupUsers(groupID int64, version *realtime.StateVersion, visibility *realtime.VisibilityResolver) []int64 {
	users := make([]int64, 0)
	for _, user := range version.Users() {
		if visibility.CanSeeGroup(user.ID, groupID, version) {
			users = append(users, user.ID)
		}
	}
	return users
}

// groupCreatedEvents builds the canonical event payload from the candidate
// group that will become visible if and only if the transaction commits.
func groupCreatedEvents(group realtime.Group) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(snapshotGroup(group))
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType: "group.created",
		Scope:     realtime.Scope{Type: "group", ID: group.ID},
		Data:      data,
	}}, nil
}

// groupUpdatedEvents builds the canonical replacement payload from the
// candidate group that will become visible if and only if the transaction
// commits.
func groupUpdatedEvents(group realtime.Group) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(snapshotGroup(group))
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType: "group.updated",
		Scope:     realtime.Scope{Type: "group", ID: group.ID},
		Data:      data,
	}}, nil
}

// groupDeletedEvents builds the canonical sanitized tombstone for users that
// could see the group before its deletion.
func groupDeletedEvents(group realtime.Group, visibleBeforeUserIDs []int64) ([]realtime.StateEventTemplate, error) {
	data, err := json.Marshal(struct {
		ID string `json:"id"`
	}{
		ID: strconv.FormatInt(group.ID, 10),
	})
	if err != nil {
		return nil, err
	}
	return []realtime.StateEventTemplate{{
		EventType:            "group.deleted",
		Scope:                realtime.Scope{Type: "group", ID: group.ID},
		Data:                 data,
		DeliveryPolicy:       realtime.StateDeliveryVisibleBefore,
		VisibleBeforeUserIDs: visibleBeforeUserIDs,
	}}, nil
}

// snapshotGroup converts one immutable group into the canonical wire payload.
func snapshotGroup(group realtime.Group) realtime.SnapshotGroup {
	etag, _ := realtime.NumericEntityETag("group", group.ID, group.Version)
	return realtime.SnapshotGroup{
		ID:         strconv.FormatInt(group.ID, 10),
		Name:       group.Name,
		Position:   group.Position,
		Visibility: group.Visibility,
		Version:    group.Version,
		ETag:       etag,
	}
}
