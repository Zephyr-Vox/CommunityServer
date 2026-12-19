package control

import (
	"encoding/json"
	"strconv"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// Response DTOs for the Protocol v2 RBAC control-plane endpoints.
// All 63-bit Snowflake IDs are encoded as decimal JSON strings, bounded
// entity versions are JSON integers, and guarded resources embed their ETag.

type roleResponse struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Rank        int64  `json:"rank"`
	Builtin     bool   `json:"builtin"`
	Immutable   bool   `json:"immutable"`
	CreatedAt   int64  `json:"created_at"`
	UpdatedAt   int64  `json:"updated_at"`
	Version     int64  `json:"version"`
	ETag        string `json:"etag"`
}

type bindingResponse struct {
	ID        string            `json:"id"`
	UserID    string            `json:"user_id"`
	RoleKey   string            `json:"role_key"`
	Scope     realtime.ScopeDTO `json:"scope"`
	CreatedAt int64             `json:"created_at"`
}

type ownerTransferResponse struct {
	PreviousOwnerID string `json:"previous_owner_id"`
	NewOwnerID      string `json:"new_owner_id"`
}

type permissionConfigResponse struct {
	Scope         realtime.ScopeDTO   `json:"scope"`
	Local         map[string][]string `json:"local"`
	LocalVersion  *int64              `json:"local_version"`
	Source        realtime.ScopeDTO   `json:"source"`
	SourceVersion int64               `json:"source_version"`
	Effective     map[string][]string `json:"effective"`
	ETag          string              `json:"etag"`
}

// newRoleResponse converts a persisted role to its Protocol v2 control-plane DTO.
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
		Version:     role.Version,
		ETag:        etag,
	}
}

// newBindingResponse converts a persisted binding to its Protocol v2 DTO.
func newBindingResponse(binding *db.UserRoleBinding) bindingResponse {
	var scopeID string
	if binding.GroupID.Valid {
		scopeID = strconv.FormatInt(binding.GroupID.Int64, 10)
	}
	if binding.ChannelID.Valid {
		scopeID = strconv.FormatInt(binding.ChannelID.Int64, 10)
	}
	return bindingResponse{
		ID:      strconv.FormatInt(binding.ID, 10),
		UserID:  strconv.FormatInt(binding.UserID, 10),
		RoleKey: binding.RoleKey,
		Scope: realtime.ScopeDTO{
			Kind: binding.ScopeType,
			ID:   scopeID,
		},
		CreatedAt: binding.CreatedAt,
	}
}

// newPermissionConfigResponse converts local/effective config rows and their
// computed ETag to the Protocol v2 control-plane shape.
func newPermissionConfigResponse(config *store.EffectiveConfig, etag string) (permissionConfigResponse, error) {
	effective, err := decodePermissionConfig(config.Source.Config)
	if err != nil {
		return permissionConfigResponse{}, err
	}
	response := permissionConfigResponse{
		Scope:         newScopeDTO(config.Scope.Type, config.Scope.ID),
		Source:        newScopeDTOFromConfigRow(config.Source),
		SourceVersion: config.Source.Version,
		Effective:     effective,
		ETag:          etag,
	}
	if config.Local != nil {
		local, err := decodePermissionConfig(config.Local.Config)
		if err != nil {
			return permissionConfigResponse{}, err
		}
		version := config.Local.Version
		response.Local = local
		response.LocalVersion = &version
	}
	return response, nil
}

// newScopeDTOFromConfigRow converts a persisted config row's scope.
func newScopeDTOFromConfigRow(config db.ScopePermissionConfig) realtime.ScopeDTO {
	if config.GroupID.Valid {
		id := config.GroupID.Int64
		return newScopeDTO(config.ScopeType, &id)
	}
	if config.ChannelID.Valid {
		id := config.ChannelID.Int64
		return newScopeDTO(config.ScopeType, &id)
	}
	return newScopeDTO(config.ScopeType, nil)
}

// newScopeDTO converts a scope kind and optional ID into realtime.ScopeDTO.
func newScopeDTO(scopeKind string, id *int64) realtime.ScopeDTO {
	dto := realtime.ScopeDTO{Kind: scopeKind}
	if id != nil && scopeKind != "server" {
		dto.ID = strconv.FormatInt(*id, 10)
	}
	return dto
}

// decodePermissionConfig decodes canonical persisted JSON for API output.
func decodePermissionConfig(raw string) (map[string][]string, error) {
	var config map[string][]string
	if err := json.Unmarshal([]byte(raw), &config); err != nil {
		return nil, err
	}
	return config, nil
}
