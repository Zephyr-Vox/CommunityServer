package control

import (
	"encoding/json"
	"errors"
	"strconv"

	"zephyr.vox/server/ce/internal/realtime"
)

// StateEventTemplates creates canonical Protocol v2 RBAC events from the exact
// candidate StateVersion that will become visible with the mutation:
//   - role.created, role.updated -> flat SnapshotRole
//   - role.deleted               -> {"key": "<role_key>"}
//   - rbac.updated               -> {"scope": ScopeDTO, "version": int64}
//   - moderation.updated         -> {"scope": ScopeDTO, "moderation_epoch": uint64}
//   - self.updated               -> flat SnapshotSelf (user-targeted)
func StateEventTemplates(change StateChange, version *realtime.StateVersion) ([]realtime.StateEventTemplate, error) {
	if version == nil {
		return nil, errors.New("rbac control: nil state version")
	}
	scope := change.Scope
	if !scope.Valid() {
		scope = realtime.Scope{Type: "server"}
	}
	events := make([]realtime.StateEventTemplate, 0, 1+len(change.UserIDs))
	switch change.EventType {
	case "role.created", "role.updated":
		role, ok := version.Role(change.RoleKey)
		if !ok {
			return nil, errors.New("rbac control: role missing from state projection")
		}
		etag, err := realtime.EntityETag("role", role.Key, role.Version)
		if err != nil {
			return nil, err
		}
		data, err := json.Marshal(realtime.SnapshotRole{
			Key:         role.Key,
			DisplayName: role.DisplayName,
			Rank:        role.Rank,
			Builtin:     role.Builtin,
			Immutable:   role.Immutable,
			Version:     role.Version,
			ETag:        etag,
		})
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType: change.EventType,
			Scope:     realtime.Scope{Type: "server"},
			Data:      data,
		})
	case "role.deleted":
		data, err := json.Marshal(struct {
			Key string `json:"key"`
		}{Key: change.RoleKey})
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType: "role.deleted",
			Scope:     realtime.Scope{Type: "server"},
			Data:      data,
		})
	case "rbac.binding.updated", "rbac.config.updated":
		data, err := rbacUpdatedData(scope, int64(version.Number()))
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType: "rbac.updated",
			Scope:     scope,
			Data:      data,
		})
		if change.EventType == "rbac.binding.updated" && scope.Type == "server" {
			userEvents, err := userUpdatedTemplates(change.UserIDs, version)
			if err != nil {
				return nil, err
			}
			events = append(events, userEvents...)
		}
	case "owner.transferred":
		if change.PreviousOwnerID <= 0 || change.NewOwnerID <= 0 {
			return nil, errors.New("rbac control: invalid owner transfer event")
		}
		serverScope := realtime.Scope{Type: "server"}
		data, err := rbacUpdatedData(serverScope, int64(version.Number()))
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType: "rbac.updated",
			Scope:     serverScope,
			Data:      data,
		})
		for _, moderationScope := range uniqueScopes(change.ModerationScopes) {
			modData, err := moderationUpdatedData(moderationScope, version.ModerationEpoch())
			if err != nil {
				return nil, err
			}
			events = append(events, realtime.StateEventTemplate{
				EventType: "moderation.updated",
				Scope:     moderationScope,
				Data:      modData,
			})
		}
		userEvents, err := userUpdatedTemplates(change.UserIDs, version)
		if err != nil {
			return nil, err
		}
		events = append(events, userEvents...)
	default:
		return nil, errors.New("rbac control: invalid state change")
	}
	for _, userID := range uniqueUserIDs(change.UserIDs) {
		if _, exists := version.User(userID); !exists {
			continue
		}
		data, err := json.Marshal(realtime.SnapshotSelfFor(userID, version))
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType:       "self.updated",
			Scope:           realtime.Scope{Type: "server"},
			Data:            data,
			DeliveryPolicy:  realtime.StateDeliveryUserTargeted,
			RecipientUserID: userID,
		})
	}
	return events, nil
}

// rbacUpdatedData encodes the consolidated Protocol v2 rbac.updated payload.
func rbacUpdatedData(scope realtime.Scope, stateVersion int64) ([]byte, error) {
	return json.Marshal(struct {
		Scope   realtime.ScopeDTO `json:"scope"`
		Version int64             `json:"version"`
	}{
		Scope:   realtime.ScopeToDTO(scope),
		Version: stateVersion,
	})
}

// uniqueScopes removes duplicate moderation invalidation scopes while
// preserving deterministic order.
func uniqueScopes(scopes []realtime.Scope) []realtime.Scope {
	seen := make(map[realtime.Scope]struct{}, len(scopes))
	unique := make([]realtime.Scope, 0, len(scopes))
	for _, scope := range scopes {
		if _, exists := seen[scope]; exists {
			continue
		}
		seen[scope] = struct{}{}
		unique = append(unique, scope)
	}
	return unique
}

// moderationUpdatedData encodes the consolidated Protocol v2
// moderation.updated payload emitted when owner transfer removes active mutes.
func moderationUpdatedData(scope realtime.Scope, epoch uint64) ([]byte, error) {
	return json.Marshal(struct {
		Scope           realtime.ScopeDTO `json:"scope"`
		ModerationEpoch uint64            `json:"moderation_epoch"`
	}{
		Scope:           realtime.ScopeToDTO(scope),
		ModerationEpoch: epoch,
	})
}

// userUpdatedTemplates emits privacy-projected user.updated broadcasts so all
// connected members observe updated server_role_keys in real time.
func userUpdatedTemplates(userIDs []int64, version *realtime.StateVersion) ([]realtime.StateEventTemplate, error) {
	ids := uniqueUserIDs(userIDs)
	events := make([]realtime.StateEventTemplate, 0, len(ids))
	for _, userID := range ids {
		if _, exists := version.User(userID); !exists {
			continue
		}
		data, err := json.Marshal(struct {
			UserID string `json:"user_id"`
		}{UserID: strconv.FormatInt(userID, 10)})
		if err != nil {
			return nil, err
		}
		events = append(events, realtime.StateEventTemplate{
			EventType:     "user.updated",
			Scope:         realtime.Scope{Type: "server"},
			Data:          data,
			SubjectUserID: userID,
		})
	}
	return events, nil
}
