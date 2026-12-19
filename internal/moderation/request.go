package moderation

// scopeRequest is the Protocol v2 uniform JSON scope. Non-server IDs remain
// decimal strings so snowflake precision is never lost.
type scopeRequest struct {
	Kind string  `json:"kind" validate:"required,oneof=server group channel"`
	ID   *string `json:"id" validate:"omitempty"`
}

// createRequest is the POST /api/v2/servers/:server_id/mutes payload.
// Client-supplied expirations always use relative duration_ms.
type createRequest struct {
	Scope      scopeRequest `json:"scope" validate:"required"`
	UserID     string       `json:"user_id" validate:"required"`
	Kind       string       `json:"kind" validate:"required,oneof=text voice desktop_audio"`
	DurationMS *int64       `json:"duration_ms" validate:"omitempty,min=1"`
	Reason     string       `json:"reason" validate:"omitempty,max=256"`
}

// updateRequest is the PATCH /api/v2/servers/:server_id/mutes/:id payload.
// DurationMS and ClearExpiry are mutually exclusive.
type updateRequest struct {
	DurationMS  *int64  `json:"duration_ms" validate:"omitempty,min=1"`
	ClearExpiry bool    `json:"clear_expiry"`
	Reason      *string `json:"reason" validate:"omitempty,max=256"`
}
