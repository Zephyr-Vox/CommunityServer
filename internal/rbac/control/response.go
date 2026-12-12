package control

import (
	"encoding/json"
	"strconv"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// Response DTOs for the RBAC control-plane endpoints (Protocol v1).
// All 63-bit IDs and versions are encoded as decimal JSON strings, and guarded
// resources embed their strong ETag directly in the DTO.

type roleResponse struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Rank        int64  `json:"rank"`
	Builtin     bool   `json:"builtin"`
	Immutable   bool   `json:"immutable"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
	Version     string `json:"version"`
	ETag        string `json:"etag"`
}

type bindingScopeResponse struct {
	Type string  `json:"type"`
	ID   *string `json:"id,omitempty"`
}

type bindingResponse struct {
	ID        string               `json:"id"`
	UserID    string               `json:"user_id"`
	RoleKey   string               `json:"role_key"`
	Scope     bindingScopeResponse `json:"scope"`
	CreatedAt int64                `json:"created_at"`
}

type ownerTransferResponse struct {
	PreviousOwnerID string `json:"previous_owner_id"`
	NewOwnerID      string `json:"new_owner_id"`
}

type configScopeResponse struct {
	Type string  `json:"type"`
	ID   *string `json:"id,omitempty"`
}

type permissionConfigResponse struct {
	Scope         configScopeResponse `json:"scope"`
	Local         map[string][]string `json:"local"`
	LocalVersion  *string             `json:"local_version"`
	Source        configScopeResponse `json:"source"`
	SourceVersion string              `json:"source_version"`
	Effective     map[string][]string `json:"effective"`
	ETag          string              `json:"etag"`
}

// newRoleResponse converts a persisted role to its public control-plane DTO.
func newRoleResponse(role *db.Role) roleResponse {
	etag, _ := realtime.EntityETag("role", role.Key, role.Version)
	return roleResponse{
		Key:         role.Key,
		DisplayName: role.DisplayName,
		Rank:        role.Rank,
		Builtin:     role.Builtin == 1,
		Immutable:   role.Immutable == 1,
		CreatedAt:   role.CreatedAt,
		UpdatedAt:   role.UpdatedAt,
		Version:     strconv.FormatInt(role.Version, 10),
		ETag:        etag,
	}
}

// newBindingResponse converts a persisted binding to its public DTO.
func newBindingResponse(binding *db.UserRoleBinding) bindingResponse {
	var scopeID *string
	if binding.GroupID.Valid {
		s := strconv.FormatInt(binding.GroupID.Int64, 10)
		scopeID = &s
	}
	if binding.ChannelID.Valid {
		s := strconv.FormatInt(binding.ChannelID.Int64, 10)
		scopeID = &s
	}
	return bindingResponse{
		ID:      strconv.FormatInt(binding.ID, 10),
		UserID:  strconv.FormatInt(binding.UserID, 10),
		RoleKey: binding.RoleKey,
		Scope: bindingScopeResponse{
			Type: binding.ScopeType,
			ID:   scopeID,
		},
		CreatedAt: binding.CreatedAt,
	}
}

// newPermissionConfigResponse converts local/effective config rows and their
// computed ETag to the public control-plane shape.
func newPermissionConfigResponse(config *store.EffectiveConfig, etag string) (permissionConfigResponse, error) {
	effective, err := decodePermissionConfig(config.Source.Config)
	if err != nil {
		return permissionConfigResponse{}, err
	}
	response := permissionConfigResponse{
		Scope:         newConfigScopeResponse(config.Scope.Type, config.Scope.ID),
		Source:        newConfigScopeResponseFromRow(config.Source),
		SourceVersion: strconv.FormatInt(config.Source.Version, 10),
		Effective:     effective,
		ETag:          etag,
	}
	if config.Local != nil {
		local, err := decodePermissionConfig(config.Local.Config)
		if err != nil {
			return permissionConfigResponse{}, err
		}
		version := strconv.FormatInt(config.Local.Version, 10)
		response.Local = local
		response.LocalVersion = &version
	}
	return response, nil
}

// newConfigScopeResponseFromRow converts a persisted config row's scope.
func newConfigScopeResponseFromRow(config db.ScopePermissionConfig) configScopeResponse {
	if config.GroupID.Valid {
		id := config.GroupID.Int64
		return newConfigScopeResponse(config.ScopeType, &id)
	}
	if config.ChannelID.Valid {
		id := config.ChannelID.Int64
		return newConfigScopeResponse(config.ScopeType, &id)
	}
	return newConfigScopeResponse(config.ScopeType, nil)
}

// newConfigScopeResponse converts a scope type and optional ID to its DTO.
func newConfigScopeResponse(scopeType string, id *int64) configScopeResponse {
	var wireID *string
	if id != nil {
		s := strconv.FormatInt(*id, 10)
		wireID = &s
	}
	return configScopeResponse{Type: scopeType, ID: wireID}
}

// decodePermissionConfig decodes canonical persisted JSON for API output.
func decodePermissionConfig(raw string) (map[string][]string, error) {
	var config map[string][]string
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		return nil, err
	}
	return config, nil
}
