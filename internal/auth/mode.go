package auth

import (
	"errors"

	"zephyr.vox/server/ce/internal/store"
)

// AuthMode selects which identity sources a CommunityServer accepts.
type AuthMode string

const (
	// AuthModeLocalOnly accepts only local username/password accounts.
	AuthModeLocalOnly AuthMode = "local_only"
	// AuthModeHybrid accepts both local accounts and ZephyrPass tickets.
	AuthModeHybrid AuthMode = "hybrid"
	// AuthModeZephyrPassOnly accepts only ZephyrPass ticket authentication.
	AuthModeZephyrPassOnly AuthMode = "zephyrpass_only"
)

// AllowsLocal reports whether local username/password auth is enabled.
func (m AuthMode) AllowsLocal() bool {
	return m == AuthModeLocalOnly || m == AuthModeHybrid
}

// AllowsZephyrPass reports whether ZephyrPass ticket auth is enabled.
func (m AuthMode) AllowsZephyrPass() bool {
	return m == AuthModeHybrid || m == AuthModeZephyrPassOnly
}

// AllowsSource reports whether accounts from authSource are currently permitted.
func (m AuthMode) AllowsSource(authSource string) bool {
	switch authSource {
	case store.AuthSourceLocal:
		return m.AllowsLocal()
	case store.AuthSourceZephyrPass:
		return m.AllowsZephyrPass()
	default:
		return false
	}
}

var (
	// ErrMethodDisabled is returned when a request uses an auth method disabled by auth.mode.
	ErrMethodDisabled = errors.New("auth: authentication method disabled")
	// ErrManagedExternally is returned when a local-only profile or password mutation targets a ZephyrPass user.
	ErrManagedExternally = errors.New("auth: account managed by zephyrpass")
	// ErrManagedLocally is returned when a ZephyrPass-only profile sync targets a local account.
	ErrManagedLocally = errors.New("auth: account managed locally")
	// ErrRemoteAccountUnavailable is returned when ZephyrPass reports the account banned or deleted.
	ErrRemoteAccountUnavailable = errors.New("auth: remote account unavailable")
	// ErrInviteRequired is returned when a new account signs up on an invite_only server without an invite code.
	ErrInviteRequired = errors.New("auth: invite code required")
	// ErrTicketInvalid is returned when a ZephyrPass ticket fails verification or replay checks.
	ErrTicketInvalid = errors.New("auth: invalid zephyrpass ticket")
	// ErrTicketExpired is returned when a ZephyrPass ticket has expired.
	ErrTicketExpired = errors.New("auth: zephyrpass ticket expired")
)
