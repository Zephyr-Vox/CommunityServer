package api

// Uniform messages for global request errors; per-field messages live in
// details.fields using bare field names.
const (
	MessageInvalidRequest   = "invalid request parameters"
	MessageMalformedRequest = "malformed request"
)

// Global Protocol v2 error codes using strict two-part <domain>.<reason> naming.
// HTTP error envelopes and WebSocket op:"err" frames share this single registry.
const (
	// request.*
	CodeInvalidParameters    = "request.invalid_parameters"
	CodeMalformedRequest     = "request.malformed"
	CodeNotFound             = "request.not_found"
	CodeMethodNotAllowed     = "request.method_not_allowed"
	CodePayloadTooLarge      = "request.payload_too_large"
	CodeUnsupportedMedia     = "request.unsupported_media_type"
	CodePreconditionRequired = "request.precondition_required"
	CodePreconditionFailed   = "request.precondition_failed"
	CodeIdempotencyMismatch  = "request.idempotency_mismatch"

	// server.*
	CodeServerNotFound = "server.not_found"
	CodeIconTooLarge   = "server.icon_too_large"
	CodeRateLimited    = "server.rate_limited"
	CodeOverloaded     = "server.overloaded"
	CodeUnavailable    = "server.unavailable"
	CodeInternal       = "server.internal_error"

	// auth.*
	CodeUnauthorized             = "auth.unauthorized"
	CodeForbidden                = "auth.forbidden"
	CodeTokenExpired             = "auth.token_expired"
	CodeInvalidCredentials       = "auth.invalid_credentials"
	CodeRefreshInvalid           = "auth.refresh_invalid"
	CodeRefreshReused            = "auth.refresh_reused"
	CodeAccountBanned            = "auth.account_banned"
	CodeRemoteAccountUnavailable = "auth.remote_account_unavailable"
	CodeMethodDisabled           = "auth.method_disabled"
	CodeManagedExternally        = "auth.managed_externally"
	CodeManagedLocally           = "auth.managed_locally"
	CodeUsernameTaken            = "auth.username_taken"
	CodeInviteRequired           = "auth.invite_required"
	CodeInviteInvalid            = "auth.invite_invalid"
	CodeInviteNotFound           = "auth.invite_not_found"
	CodeActivationInvalid        = "auth.activation_invalid"
	CodeOwnerAlreadyExists       = "auth.owner_already_exists"
	CodeInvalidPassword          = "auth.invalid_password"
	CodeTicketInvalid            = "auth.ticket_invalid"
	CodeTicketExpired            = "auth.ticket_expired"

	// user.*
	CodeUserNotFound   = "user.not_found"
	CodeUserSelfAction = "user.self_action"
	CodeAvatarTooLarge = "user.avatar_too_large"

	// rbac.*
	CodeProtectedTarget    = "rbac.protected_target"
	CodeLastOwnerProtected = "rbac.last_owner_protected"
	CodeRoleProtected      = "rbac.role_protected"
	CodeRoleInUse          = "rbac.role_in_use"
	CodeRoleNotFound       = "rbac.role_not_found"
	CodeRoleAlreadyExists  = "rbac.role_already_exists"
	CodeBindingNotFound    = "rbac.binding_not_found"

	// group.*
	CodeGroupNotFound     = "group.not_found"
	CodeGroupNotEmpty     = "group.not_empty"
	CodeGroupLimitReached = "group.limit_reached"

	// channel.*
	CodeChannelNotFound              = "channel.not_found"
	CodeChannelInUse                 = "channel.in_use"
	CodeChannelFull                  = "channel.full"
	CodeChannelNotVoice              = "channel.not_voice"
	CodeChannelPrivateParentRequired = "channel.private_parent_required"
	CodeChannelLimitReached          = "channel.limit_reached"

	// moderation.*
	CodeMuteNotFound     = "moderation.mute_not_found"
	CodeMuteConflict     = "moderation.mute_conflict"
	CodeMuteLimitReached = "moderation.mute_limit_reached"

	// sync.*
	CodeSyncResyncRequired  = "sync.resync_required"
	CodeSyncTooManyInflight = "sync.too_many_inflight"

	// voice.*
	CodeVoiceTakeoverRequired = "voice.takeover_required"
	CodeVoiceSessionStale     = "voice.session_stale"
	CodeVoiceSessionExpired   = "voice.session_expired"
	CodeVoiceSessionRevoked   = "voice.session_revoked"
	CodeVoiceNotInChannel     = "voice.not_in_channel"
)
