package control

// Request DTOs for the Protocol v2 RBAC control-plane endpoints.
// All 63-bit Snowflake identifiers are encoded as decimal JSON strings.

type scopeRequest struct {
	Kind string  `json:"kind" validate:"required,oneof=server group channel"`
	ID   *string `json:"id"`
}

type createRoleRequest struct {
	Key         string `json:"key" validate:"required,max=64"`
	DisplayName string `json:"display_name" validate:"required,min=1,max=64"`
	Rank        int64  `json:"rank" validate:"min=0,max=999999"`
}

type updateRoleRequest struct {
	DisplayName *string `json:"display_name" validate:"omitempty,min=1,max=64"`
	Rank        *int64  `json:"rank" validate:"omitempty,min=0,max=999999"`
}

type createBindingRequest struct {
	UserID  string       `json:"user_id" validate:"required"`
	RoleKey string       `json:"role_key" validate:"required,max=64"`
	Scope   scopeRequest `json:"scope" validate:"required"`
}

type ownerTransferRequest struct {
	TargetUserID string `json:"target_user_id" validate:"required"`
}

type updateConfigRequest struct {
	Scope  scopeRequest        `json:"scope" validate:"required"`
	Config map[string][]string `json:"config" validate:"required"`
}

type resetConfigRequest struct {
	Scope scopeRequest `json:"scope" validate:"required"`
}
