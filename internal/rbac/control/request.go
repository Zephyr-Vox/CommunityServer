package control

// Request DTOs for the RBAC control-plane endpoints (Protocol v1).
// All 63-bit Snowflake identifiers are encoded as decimal JSON strings.

type createRoleRequest struct {
	Key         string `json:"key" validate:"required,max=64"`
	DisplayName string `json:"display_name" validate:"required,min=1,max=64"`
	Rank        int64  `json:"rank" validate:"min=0,max=999999"`
}

type updateRoleRequest struct {
	DisplayName *string `json:"display_name" validate:"omitempty,min=1,max=64"`
	Rank        *int64  `json:"rank" validate:"omitempty,min=0,max=999999"`
}

type bindingScopeRequest struct {
	Type string  `json:"type" validate:"required,oneof=server group channel"`
	ID   *string `json:"id"`
}

type createBindingRequest struct {
	UserID  string              `json:"user_id" validate:"required"`
	RoleKey string              `json:"role_key" validate:"required,max=64"`
	Scope   bindingScopeRequest `json:"scope" validate:"required"`
}

type ownerTransferRequest struct {
	TargetUserID string `json:"target_user_id" validate:"required"`
}

type configScopeRequest struct {
	Type string  `json:"type" validate:"required,oneof=server group channel"`
	ID   *string `json:"id"`
}

type updateConfigRequest struct {
	Scope  configScopeRequest  `json:"scope" validate:"required"`
	Config map[string][]string `json:"config" validate:"required"`
}

type resetConfigRequest struct {
	Scope configScopeRequest `json:"scope" validate:"required"`
}
