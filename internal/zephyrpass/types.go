// Package zephyrpass integrates CommunityServer with a ZephyrPass identity
// provider: discovery, JWKS caching, offline and confidential ticket
// verification, batched public profile lookup, and SSRF-safe avatar fetching.
package zephyrpass

import (
	"errors"

	"github.com/golang-jwt/jwt/v5"
)

// TokenTypeTicket is the required JWT typ header for ZephyrPass cross-service tickets.
const TokenTypeTicket = "zephyrpass-ticket+jwt"

var (
	// ErrInvalidConfig is returned when discovery metadata or configuration is invalid.
	ErrInvalidConfig = errors.New("zephyrpass: invalid configuration or discovery document")
	// ErrRemoteUnavailable is returned when the ZephyrPass server cannot be reached or rejects the server's credentials.
	ErrRemoteUnavailable = errors.New("zephyrpass: remote service unavailable")
	// ErrTicketInvalid is returned when a ticket fails signature, claim, replay, or fingerprint checks.
	ErrTicketInvalid = errors.New("zephyrpass: invalid ticket")
	// ErrTicketExpired is returned when a ticket JWT has passed its expiry time.
	ErrTicketExpired = errors.New("zephyrpass: ticket expired")
	// ErrAccountUnavailable is returned when the ZephyrPass user is banned or deleted.
	ErrAccountUnavailable = errors.New("zephyrpass: account unavailable")
	// ErrInvalidAvatar is returned when a fetched avatar violates SSRF, type, size, or digest checks.
	ErrInvalidAvatar = errors.New("zephyrpass: invalid avatar")
)

// DiscoveryDoc holds the subset of /.well-known/zephyrpass-configuration used
// by CommunityServer.
type DiscoveryDoc struct {
	Issuer              string `json:"issuer"`
	JWKSURI             string `json:"jwks_uri"`
	AvatarBaseURL       string `json:"avatar_base_url"`
	TokenVerifyEndpoint string `json:"token_verify_endpoint"`
	UsersBatchEndpoint  string `json:"users_batch_endpoint"`
}

// Profile carries the Tier-1 public display identity embedded in a ticket.
type Profile struct {
	Username   string  `json:"username"`
	Nickname   string  `json:"nickname"`
	AvatarURL  *string `json:"avatar_url"`
	AvatarHash *string `json:"avatar_hash"`
}

// TicketClaims represents the JWT payload of a zephyrpass-ticket+jwt.
type TicketClaims struct {
	jwt.RegisteredClaims
	AuthVersion    int64   `json:"ver"`
	ProfileVersion int64   `json:"pver"`
	ServerFP       string  `json:"sfp,omitempty"`
	Profile        Profile `json:"profile"`
}

// VerifiedTicket is the normalized result of either local JWKS verification or
// remote POST /api/v1/tokens/verify redemption.
type VerifiedTicket struct {
	Sub            string
	Audience       string
	JTI            string
	AuthVersion    int64
	ProfileVersion int64
	ServerFP       string
	ExpiresAtMS    int64
	Profile        Profile
}

// PublicUser is one entry returned by POST /api/v1/users/batch.
type PublicUser struct {
	ID             string  `json:"id"`
	Username       string  `json:"username"`
	Nickname       string  `json:"nickname"`
	AvatarURL      *string `json:"avatar_url"`
	AvatarHash     *string `json:"avatar_hash"`
	ProfileVersion int64   `json:"profile_version"`
	Status         string  `json:"status"`
}

// envelope matches the ZephyrPass /api/v1 response envelope.
type envelope[T any] struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Data    T      `json:"data"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type verifyRequest struct {
	Token    string `json:"token"`
	Audience string `json:"audience,omitempty"`
	ServerFP string `json:"server_fp,omitempty"`
}

type verifyResponse struct {
	Sub            string  `json:"sub"`
	Audience       string  `json:"audience"`
	JTI            string  `json:"jti"`
	AuthVersion    int64   `json:"auth_version"`
	ProfileVersion int64   `json:"profile_version"`
	ServerFP       string  `json:"server_fp,omitempty"`
	ExpiresAt      int64   `json:"expires_at,omitempty"`
	Profile        Profile `json:"profile"`
}

type batchUsersRequest struct {
	IDs []string `json:"ids"`
}

type batchUsersResponse struct {
	Users []PublicUser `json:"users"`
}
