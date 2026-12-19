package api

// Uniform messages for global request errors; per-field messages live in
// data.fields using bare field names.
const (
	MessageInvalidRequest   = "invalid request parameters"
	MessageMalformedRequest = "malformed request"
)

// Global Protocol v1 error codes using strict two-part <domain>.<reason> naming.
// HTTP responses and WebSocket command.error frames share this single registry.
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
	CodeRateLimited = "server.rate_limited"
	CodeUnavailable = "server.unavailable"
	CodeOverloaded  = "server.overloaded"
	CodeInternal    = "server.internal_error"

	// auth.*
	CodeUnauthorized             = "auth.unauthorized"
	CodeTokenExpired             = "auth.token_expired"
	CodeInvalidCredentials       = "auth.invalid_credentials"
	CodeRefreshInvalid           = "auth.refresh_invalid"
	CodeRefreshReused            = "auth.refresh_reused"
	CodeAccountBanned            = "auth.account_banned"
	CodeUsernameTaken            = "auth.username_taken"
	CodeInviteInvalid            = "auth.invite_invalid"
	CodeInviteNotFound           = "auth.invite_not_found"
	CodeInviteExpired            = "auth.invite_expired"
	CodeActivationInvalid        = "auth.activation_invalid"
	CodeOwnerAlreadyExists       = "auth.owner_already_exists"
	CodeRegistrationDisabled     = "auth.registration_disabled"
	CodeInvalidPassword          = "auth.invalid_password"
	CodeMethodDisabled           = "auth.method_disabled"
	CodeInviteRequired           = "auth.invite_required"
	CodeManagedExternally        = "auth.managed_externally"
	CodeRemoteAccountUnavailable = "auth.remote_account_unavailable"
	CodeTicketInvalid            = "auth.ticket_invalid"
	CodeTicketExpired            = "auth.ticket_expired"

	// user.*
	CodeUserNotFound   = "user.not_found"
	CodeUserSelfAction = "user.self_action"
	CodeAvatarTooLarge = "user.avatar_too_large"

	// rbac.*
	CodeForbidden          = "rbac.forbidden"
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
	CodeChannelFull                  = "channel.full"
	CodeChannelNotVoice              = "channel.not_voice"
	CodeChannelPrivateParentRequired = "channel.private_parent_required"
	CodeChannelLimitReached          = "channel.limit_reached"

	// moderation.*
	CodeMuteNotFound     = "moderation.mute_not_found"
	CodeMuteConflict     = "moderation.mute_conflict"
	CodeMuteLimitReached = "moderation.limit_reached"

	// sync.*
	CodeSyncIncomplete      = "sync.incomplete"
	CodeSyncTooManyInflight = "sync.too_many_inflight"

	// voice.*
	CodeVoiceControlUnavailable = "voice.control_unavailable"
	CodeVoiceTakeoverRequired   = "voice.takeover_required"
	CodeVoiceSessionStale       = "voice.session_stale"
	CodeVoiceSessionExpired     = "voice.session_expired"
	CodeVoiceSessionRevoked     = "voice.session_revoked"
	CodeVoiceNotInChannel       = "voice.not_in_channel"
)
