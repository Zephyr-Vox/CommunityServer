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

// ListGroupAccess returns one actor-manageable page of a group's ACL entries
// using keyset pagination (ID ASC) and the group entity ETag.
func (s *Service) ListGroupAccess(ctx context.Context, actorID, groupID, cursorID, limit int64) (api.Page[AccessResponse], string, error) {
	version, err := s.currentVersion()
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	group, decision, err := s.authorizeGroupTarget(ctx, actorID, groupID, rbac.PermGroupManage, version)
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	if !decision.Allow {
		return api.Page[AccessResponse]{}, "", ErrPermissionRequired
	}
	etag, err := realtime.NumericEntityETag("group", group.ID, group.Version)
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	entries := version.GroupAccess(groupID)
	items, nextCursor := paginateAccessEntries(entries, cursorID, limit)
	return api.NewPage(items, nextCursor, int64(len(entries))), etag, nil
}

// ListChannelAccess returns one actor-manageable page of a channel's ACL
// entries using keyset pagination (ID ASC) and the channel entity ETag.
func (s *Service) ListChannelAccess(ctx context.Context, actorID, channelID, cursorID, limit int64) (api.Page[AccessResponse], string, error) {
	version, err := s.currentVersion()
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	ch, decision, err := s.authorizeChannelTarget(ctx, actorID, channelID, rbac.PermChannelManage, version)
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	if !decision.Allow {
		return api.Page[AccessResponse]{}, "", ErrPermissionRequired
	}
	etag, err := realtime.NumericEntityETag("channel", ch.ID, ch.Version)
	if err != nil {
		return api.Page[AccessResponse]{}, "", err
	}
	entries := version.ChannelAccess(channelID)
	items, nextCursor := paginateAccessEntries(entries, cursorID, limit)
	return api.NewPage(items, nextCursor, int64(len(entries))), etag, nil
}

// AddGroupAccess creates one group ACL entry after exact group.manage
// reauthorization and ETag comparison inside the sequencer. Duplicate entries
// are no-ops and retain the group's current ETag without allocating a GEID.
func (s *Service) AddGroupAccess(ctx context.Context, actorID, groupID int64, expectedETag string, principal AccessPrincipalInput) (AccessMutation, error) {
	if err := validateAccessPrincipal(principal); err != nil {
		return AccessMutation{}, err
	}
	result, err := s.runMutation(ctx, actorID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		status := http.StatusOK
		if value.created {
			status = http.StatusCreated
		}
		return status, snapshotAccessResponse(value.access), store.IdempotencyHeaders{ETag: value.etag}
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
		if !accessPrincipalExists(principal, version) {
			return mutationValue{}, ErrAccessPrincipalNotFound
		}
		if entry, exists := matchingAccess(version.GroupAccess(groupID), principal); exists {
			etag, err := realtime.NumericEntityETag("group", group.ID, group.Version)
			if err != nil {
				return mutationValue{}, err
			}
			return mutationValue{access: entry, etag: etag, noop: true}, nil
		}
		count, err := txStores.Access.CountGroup(commandCtx, groupID)
		if err != nil {
			return mutationValue{}, err
		}
		if count >= maxAccessEntries {
			return mutationValue{}, ErrResourceLimit
		}
		if _, err := txStores.Access.AddGroup(commandCtx, groupID, accessPrincipalStoreValue(principal)); err != nil {
			return mutationValue{}, err
		}
		if _, err := txStores.Channels.TouchGroup(commandCtx, groupID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updated, exists := candidate.Version().Group(groupID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		entry, exists := matchingAccess(candidate.Version().GroupAccess(groupID), principal)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := groupAccessEvents(updated)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, accessPrincipalVisibilityUsers(principal, candidate.Version())); err != nil {
			return mutationValue{}, err
		}
		etag, err := realtime.NumericEntityETag("group", updated.ID, updated.Version)
		if err != nil {
			return mutationValue{}, err
		}
		return mutationValue{access: entry, etag: etag, created: true}, nil
	})
	if err != nil {
		return AccessMutation{}, err
	}
	return AccessMutation{Entry: result.value.access, ETag: result.value.etag, Created: result.value.created, State: result.state}, nil
}

// DeleteGroupAccess removes one group ACL entry after exact group.manage
// reauthorization and ETag comparison inside the sequencer. A mismatched ACL
// ID is not distinguished from an absent one.
func (s *Service) DeleteGroupAccess(ctx context.Context, actorID, groupID, accessID int64, expectedETag string) (AccessMutation, error) {
	result, err := s.runMutationWithVoiceGate(ctx, actorID, voiceGateTarget{kind: voiceGateGroupAccess, id: groupID, accessID: accessID}, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{ETag: value.etag}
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
		deletedEntry, exists := findAccessEntry(version.GroupAccess(groupID), accessID)
		if !exists {
			return mutationValue{}, ErrTargetNotFound
		}
		if _, err := txStores.Access.DeleteGroup(commandCtx, groupID, accessID); err != nil {
			return mutationValue{}, err
		}
		if _, err := txStores.Channels.TouchGroup(commandCtx, groupID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updated, exists := candidate.Version().Group(groupID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := groupAccessEvents(updated)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, accessEntryVisibilityUsers(deletedEntry, candidate.Version())); err != nil {
			return mutationValue{}, err
		}
		etag, err := realtime.NumericEntityETag("group", updated.ID, updated.Version)
		if err != nil {
			return mutationValue{}, err
		}
		return mutationValue{etag: etag}, nil
	})
	if err != nil {
		return AccessMutation{}, err
	}
	return AccessMutation{ETag: result.value.etag, State: result.state}, nil
}

// AddChannelAccess creates one channel ACL entry after exact channel.invite
// reauthorization and ETag comparison inside the sequencer. When GrantParent
// is set, the same principal is atomically added to the parent group after a
// second group.manage authorization under the channel's single If-Match header.
func (s *Service) AddChannelAccess(ctx context.Context, actorID, channelID int64, expectedETag string, input ChannelAccessInput) (AccessMutation, error) {
	if err := validateAccessPrincipal(input.Principal); err != nil {
		return AccessMutation{}, err
	}
	result, err := s.runMutation(ctx, actorID, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		status := http.StatusOK
		if value.created {
			status = http.StatusCreated
		}
		return status, snapshotAccessResponse(value.access), store.IdempotencyHeaders{ETag: value.etag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		channel, decision, err := s.authorizeChannelTarget(commandCtx, actorID, channelID, rbac.PermChannelInvite, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("channel", channel.ID, channel.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		if !accessPrincipalExists(input.Principal, version) {
			return mutationValue{}, ErrAccessPrincipalNotFound
		}

		childEntry, childExists := matchingAccess(version.ChannelAccess(channelID), input.Principal)
		var parent realtime.Group
		parentExists := false
		parentChanged := false
		if channel.GroupID != nil {
			var exists bool
			parent, exists = version.Group(*channel.GroupID)
			if !exists {
				return mutationValue{}, ErrRealtimeUnavailable
			}
			_, parentExists = matchingAccess(version.GroupAccess(parent.ID), input.Principal)
			if parent.Visibility == "private" && !parentExists && !input.GrantParent {
				return mutationValue{}, ErrParentAccessRequired
			}
			if input.GrantParent {
				parentDecision, err := s.authorize(commandCtx, actorID, realtime.Scope{Type: "group", ID: parent.ID}, rbac.PermGroupManage, version)
				if err != nil {
					return mutationValue{}, err
				}
				if !parentDecision.Visible {
					return mutationValue{}, ErrTargetNotFound
				}
				if !parentDecision.Allow {
					return mutationValue{}, ErrPermissionRequired
				}
				parentChanged = !parentExists
			}
		} else if input.GrantParent {
			return mutationValue{}, ErrParentAccessRequired
		}

		childChanged := !childExists
		if !childChanged && !parentChanged {
			etag, err := realtime.NumericEntityETag("channel", channel.ID, channel.Version)
			if err != nil {
				return mutationValue{}, err
			}
			return mutationValue{access: childEntry, etag: etag, noop: true}, nil
		}
		if parentChanged {
			count, err := txStores.Access.CountGroup(commandCtx, parent.ID)
			if err != nil {
				return mutationValue{}, err
			}
			if count >= maxAccessEntries {
				return mutationValue{}, ErrResourceLimit
			}
			if _, err := txStores.Access.AddGroup(commandCtx, parent.ID, accessPrincipalStoreValue(input.Principal)); err != nil {
				return mutationValue{}, err
			}
			if _, err := txStores.Channels.TouchGroup(commandCtx, parent.ID); err != nil {
				return mutationValue{}, err
			}
		}
		if childChanged {
			count, err := txStores.Access.CountChannel(commandCtx, channelID)
			if err != nil {
				return mutationValue{}, err
			}
			if count >= maxAccessEntries {
				return mutationValue{}, ErrResourceLimit
			}
			if _, err := txStores.Access.AddChannel(commandCtx, channelID, accessPrincipalStoreValue(input.Principal)); err != nil {
				return mutationValue{}, err
			}
			if _, err := txStores.Channels.Touch(commandCtx, channelID); err != nil {
				return mutationValue{}, err
			}
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updatedChannel, exists := candidate.Version().Channel(channelID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		entry, exists := matchingAccess(candidate.Version().ChannelAccess(channelID), input.Principal)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events := make([]realtime.StateEventTemplate, 0, 4)
		if parentChanged {
			updatedParent, exists := candidate.Version().Group(parent.ID)
			if !exists {
				return mutationValue{}, ErrRealtimeUnavailable
			}
			parentEvents, err := groupAccessEvents(updatedParent)
			if err != nil {
				return mutationValue{}, err
			}
			events = append(events, parentEvents...)
		}
		if childChanged {
			channelEvents, err := channelAccessEvents(updatedChannel)
			if err != nil {
				return mutationValue{}, err
			}
			events = append(events, channelEvents...)
		}
		if _, err := s.executionReserve(execution, candidate, events, accessPrincipalVisibilityUsers(input.Principal, candidate.Version())); err != nil {
			return mutationValue{}, err
		}
		etag, err := realtime.NumericEntityETag("channel", updatedChannel.ID, updatedChannel.Version)
		if err != nil {
			return mutationValue{}, err
		}
		return mutationValue{access: entry, etag: etag, created: true}, nil
	})
	if err != nil {
		return AccessMutation{}, err
	}
	return AccessMutation{Entry: result.value.access, ETag: result.value.etag, Created: result.value.created, State: result.state}, nil
}

// DeleteChannelAccess removes one channel ACL entry after exact channel.invite
// reauthorization and ETag comparison inside the sequencer. A mismatched ACL
// ID is not distinguished from an absent one.
func (s *Service) DeleteChannelAccess(ctx context.Context, actorID, channelID, accessID int64, expectedETag string) (AccessMutation, error) {
	result, err := s.runMutationWithVoiceGate(ctx, actorID, voiceGateTarget{kind: voiceGateChannelAccess, id: channelID, accessID: accessID}, func(value mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{ETag: value.etag}
	}, func(commandCtx context.Context, txStores *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		channel, decision, err := s.authorizeChannelTarget(commandCtx, actorID, channelID, rbac.PermChannelInvite, version)
		if err != nil {
			return mutationValue{}, err
		}
		if err := entityETagMatches("channel", channel.ID, channel.Version, expectedETag); err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		deletedEntry, exists := findAccessEntry(version.ChannelAccess(channelID), accessID)
		if !exists {
			return mutationValue{}, ErrTargetNotFound
		}
		if _, err := txStores.Access.DeleteChannel(commandCtx, channelID, accessID); err != nil {
			return mutationValue{}, err
		}
		if _, err := txStores.Channels.Touch(commandCtx, channelID); err != nil {
			return mutationValue{}, err
		}
		candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
		if err != nil {
			return mutationValue{}, err
		}
		updated, exists := candidate.Version().Channel(channelID)
		if !exists {
			return mutationValue{}, ErrRealtimeUnavailable
		}
		events, err := channelAccessEvents(updated)
		if err != nil {
			return mutationValue{}, err
		}
		if _, err := s.executionReserve(execution, candidate, events, accessEntryVisibilityUsers(deletedEntry, candidate.Version())); err != nil {
			return mutationValue{}, err
		}
		etag, err := realtime.NumericEntityETag("channel", updated.ID, updated.Version)
		if err != nil {
			return mutationValue{}, err
		}
		return mutationValue{etag: etag}, nil
	})
	if err != nil {
		return AccessMutation{}, err
	}
	return AccessMutation{ETag: result.value.etag, State: result.state}, nil
}

// validateAccessPrincipal enforces the exact-one ACL principal shape before a
// command is admitted. The service repeats this boundary validation so callers
// outside HTTP cannot create malformed ACL rows.
func validateAccessPrincipal(principal AccessPrincipalInput) error {
	if principal.Type == "user" && principal.UserID != nil && *principal.UserID > 0 && principal.RoleKey == nil {
		return nil
	}
	if principal.Type == "role" && principal.UserID == nil && principal.RoleKey != nil && *principal.RoleKey != "" {
		return nil
	}
	return ErrInvalidAccessPrincipal
}

// accessPrincipalStoreValue converts an already validated service principal to
// the persistence-layer representation used by the ACL stores.
func accessPrincipalStoreValue(principal AccessPrincipalInput) store.AccessPrincipal {
	return store.AccessPrincipal{Type: principal.Type, UserID: principal.UserID, RoleKey: principal.RoleKey}
}

// accessPrincipalExists verifies that an ACL principal still exists in the
// immutable command state before a database insert can rely on its foreign key.
func accessPrincipalExists(principal AccessPrincipalInput, version *realtime.StateVersion) bool {
	if version == nil {
		return false
	}
	if principal.Type == "user" && principal.UserID != nil {
		_, exists := version.User(*principal.UserID)
		return exists
	}
	if principal.Type == "role" && principal.RoleKey != nil {
		_, exists := version.Role(*principal.RoleKey)
		return exists
	}
	return false
}

// matchingAccess returns the ACL entry whose principal exactly matches input.
// It deliberately does not resolve role applicability because parent ACL
// checks must prove that this exact requested principal has a stored entry.
func matchingAccess(entries []realtime.AccessEntry, principal AccessPrincipalInput) (realtime.AccessEntry, bool) {
	for _, entry := range entries {
		if entry.PrincipalType != principal.Type {
			continue
		}
		if principal.Type == "user" && principal.UserID != nil && entry.UserID != nil && *entry.UserID == *principal.UserID {
			return entry, true
		}
		if principal.Type == "role" && principal.RoleKey != nil && entry.RoleKey != nil && *entry.RoleKey == *principal.RoleKey {
			return entry, true
		}
	}
	return realtime.AccessEntry{}, false
}

// accessEntryIDExists reports whether accessID belongs to one resource's
// immutable ACL slice, preventing nested DELETE paths from leaking other IDs.
func accessEntryIDExists(entries []realtime.AccessEntry, accessID int64) bool {
	for _, entry := range entries {
		if entry.ID == accessID {
			return true
		}
	}
	return false
}

// accessPrincipalVisibilityUsers returns the minimal user set whose visibility
// can change when adding or updating an ACL entry for principal.
func accessPrincipalVisibilityUsers(principal AccessPrincipalInput, version *realtime.StateVersion) []int64 {
	if principal.Type == "user" && principal.UserID != nil && *principal.UserID > 0 {
		return []int64{*principal.UserID}
	}
	return allVersionUserIDs(version)
}

// accessEntryVisibilityUsers returns the minimal user set whose visibility can
// change when deleting one existing ACL entry.
func accessEntryVisibilityUsers(entry realtime.AccessEntry, version *realtime.StateVersion) []int64 {
	if entry.UserID != nil && *entry.UserID > 0 {
		return []int64{*entry.UserID}
	}
	return allVersionUserIDs(version)
}

// findAccessEntry locates an ACL entry by ID from a published access slice.
func findAccessEntry(entries []realtime.AccessEntry, accessID int64) (realtime.AccessEntry, bool) {
	for _, entry := range entries {
		if entry.ID == accessID {
			return entry, true
		}
	}
	return realtime.AccessEntry{}, false
}

// groupAccessEvents emits the canonical replacement group event followed by
// the consolidated Protocol v2 access.updated invalidation event.
func groupAccessEvents(group realtime.Group) ([]realtime.StateEventTemplate, error) {
	events, err := groupUpdatedEvents(group)
	if err != nil {
		return nil, err
	}
	scope := realtime.Scope{Type: "group", ID: group.ID}
	data, err := json.Marshal(struct {
		Scope   realtime.ScopeDTO `json:"scope"`
		Version int64             `json:"version"`
	}{
		Scope:   realtime.ScopeToDTO(scope),
		Version: group.Version,
	})
	if err != nil {
		return nil, err
	}
	return append(events, realtime.StateEventTemplate{
		EventType: "access.updated",
		Scope:     scope,
		Data:      data,
	}), nil
}

// channelAccessEvents emits the canonical replacement channel event followed
// by the consolidated Protocol v2 access.updated invalidation event.
func channelAccessEvents(channel realtime.Channel) ([]realtime.StateEventTemplate, error) {
	events, err := channelUpdatedEvents(channel)
	if err != nil {
		return nil, err
	}
	scope := realtime.Scope{Type: "channel", ID: channel.ID}
	data, err := json.Marshal(struct {
		Scope   realtime.ScopeDTO `json:"scope"`
		Version int64             `json:"version"`
	}{
		Scope:   realtime.ScopeToDTO(scope),
		Version: channel.Version,
	})
	if err != nil {
		return nil, err
	}
	return append(events, realtime.StateEventTemplate{
		EventType: "access.updated",
		Scope:     scope,
		Data:      data,
	}), nil
}

// paginateAccessEntries slices ascending ID-ordered ACL entries past cursorID.
func paginateAccessEntries(entries []realtime.AccessEntry, cursorID, limit int64) ([]AccessResponse, string) {
	items := make([]AccessResponse, 0)
	var nextCursor string
	for _, entry := range entries {
		if cursorID > 0 && entry.ID <= cursorID {
			continue
		}
		if int64(len(items)) == limit {
			lastID, _ := strconv.ParseInt(items[len(items)-1].ID, 10, 64)
			nextCursor = api.EncodeIDCursor(lastID)
			break
		}
		items = append(items, snapshotAccessResponse(entry))
	}
	return items, nextCursor
}
