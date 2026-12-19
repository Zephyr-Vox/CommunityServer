package auth

// Request payloads for the Protocol v2 authentication and account endpoints.

type loginRequest struct {
	Username string `json:"username" validate:"required,username"`
	Password string `json:"password" validate:"required"`
	DeviceID string `json:"device_id" validate:"required,device_id"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token" validate:"required"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type registerRequest struct {
	Username string `json:"username" validate:"required,username"`
	Password string `json:"password" validate:"required,password"`
	Nickname string `json:"nickname" validate:"omitempty,max=32"`
	Invite   string `json:"invite" validate:"omitempty,invite_code"`
	DeviceID string `json:"device_id" validate:"required,device_id"`
}

type zephyrPassLoginRequest struct {
	Ticket   string `json:"ticket" validate:"required"`
	DeviceID string `json:"device_id" validate:"required,device_id"`
	Invite   string `json:"invite" validate:"omitempty,invite_code"`
}

type syncProfileRequest struct {
	Ticket string `json:"ticket" validate:"required"`
}

type activateRequest struct {
	Code     string `json:"code" validate:"required,activation_code"`
	Username string `json:"username" validate:"required,username"`
	Password string `json:"password" validate:"required,password"`
	Nickname string `json:"nickname" validate:"omitempty,max=32"`
	DeviceID string `json:"device_id" validate:"required,device_id"`
}

type activateZephyrPassRequest struct {
	Code     string `json:"code" validate:"required,activation_code"`
	Ticket   string `json:"ticket" validate:"required"`
	DeviceID string `json:"device_id" validate:"required,device_id"`
}

// activationIdentityRequest is the validated, code-free DTO hashed into the
// first-owner idempotency identity. Password remains only in the in-memory
// request while the HMAC is computed and is never persisted.
type activationIdentityRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Nickname string `json:"nickname"`
	DeviceID string `json:"device_id"`
}

type inviteCreateRequest struct {
	RoleKey    string `json:"role_key" validate:"omitempty,max=64"`
	MaxUses    *int64 `json:"max_uses" validate:"omitempty,min=1"`
	DurationMS *int64 `json:"duration_ms" validate:"omitempty,min=1"`
}

type updateProfileRequest struct {
	Nickname *string `json:"nickname" validate:"omitempty,min=1,max=32"`
}

type resetPasswordRequest struct {
	NewPassword string `json:"new_password" validate:"required,password"`
}

type changeOwnPasswordRequest struct {
	CurrentPassword string `json:"current_password" validate:"required"`
	NewPassword     string `json:"new_password" validate:"required,password"`
}
