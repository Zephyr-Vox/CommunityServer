package auth

import (
	"errors"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	// ErrInvalidAccessClaims is returned when a signed token omits a required
	// identity claim or carries an invalid identity value.
	ErrInvalidAccessClaims = errors.New("auth: invalid access token claims")
)

// Claims is the Protocol v2 access token payload. Standard JWT claims carry
// issuer (installation_id), subject (decimal user ID), issued-at, and expiry;
// sid carries the decimal login-session ID and ver carries auth_version.
// Roles and ban state are always resolved server-side per request.
type Claims struct {
	jwt.RegisteredClaims
	// SID binds the access token to one persisted login session as a decimal
	// string Snowflake ID.
	SID string `json:"sid"`
	// Ver is the user's auth_version at signing time. Resolvers reject tokens
	// whose version is behind the current one, which is how password changes
	// revoke previously issued access tokens.
	Ver int64 `json:"ver"`

	// UserID and LoginSessionID are parsed from Subject and SID during
	// Validate and SignAccess so callers do not re-parse strings.
	UserID         int64 `json:"-"`
	LoginSessionID int64 `json:"-"`
}

// Validate enforces the Protocol v2 access token claims and parses Subject and
// SID into positive 63-bit Snowflake identifiers.
func (c *Claims) Validate() error {
	if c == nil || c.Issuer == "" || c.Ver < 0 || c.ExpiresAt == nil {
		return ErrInvalidAccessClaims
	}
	uid, err := strconv.ParseInt(c.Subject, 10, 64)
	if err != nil || uid <= 0 {
		return ErrInvalidAccessClaims
	}
	sid, err := strconv.ParseInt(c.SID, 10, 64)
	if err != nil || sid <= 0 {
		return ErrInvalidAccessClaims
	}
	c.UserID = uid
	c.LoginSessionID = sid
	return nil
}

// SignAccess issues an HS256 Protocol v2 access token for issuer, userID, and
// loginSessionID valid for ttl. The login session must already be persisted.
func SignAccess(secret []byte, issuer string, userID, authVersion, loginSessionID int64, ttl time.Duration, now time.Time) (string, error) {
	claims := &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   strconv.FormatInt(userID, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		SID:            strconv.FormatInt(loginSessionID, 10),
		Ver:            authVersion,
		UserID:         userID,
		LoginSessionID: loginSessionID,
	}
	if err := claims.Validate(); err != nil {
		return "", err
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(secret)
}

// ParseAccess verifies the token signature, optional expectedIssuer, and expiry
// (with 5-second clock leeway for HTTP requests) and returns its claims.
func ParseAccess(secret []byte, expectedIssuer, tokenString string) (*Claims, error) {
	opts := []jwt.ParserOption{jwt.WithLeeway(5 * time.Second)}
	if expectedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(expectedIssuer))
	}
	return parseAccessWithOptions(secret, tokenString, opts...)
}

// ParseAccessStrict verifies the token signature, optional expectedIssuer, and
// strict expiry (exp > now, zero leeway). WebSocket upgrade and auth.update use
// this so already-expired tokens are rejected instead of accepted with a 0ms
// disconnect lease.
func ParseAccessStrict(secret []byte, expectedIssuer, tokenString string, now time.Time) (*Claims, error) {
	opts := []jwt.ParserOption{
		jwt.WithLeeway(0),
		jwt.WithTimeFunc(func() time.Time { return now }),
	}
	if expectedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(expectedIssuer))
	}
	claims, err := parseAccessWithOptions(secret, tokenString, opts...)
	if err != nil {
		return nil, err
	}
	if claims.ExpiresAt == nil || !claims.ExpiresAt.Time.After(now) {
		return nil, jwt.ErrTokenExpired
	}
	return claims, nil
}

// parseAccessWithOptions parses and validates an HS256 access token using opts.
func parseAccessWithOptions(secret []byte, tokenString string, opts ...jwt.ParserOption) (*Claims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("auth: unexpected signing method")
		}
		return secret, nil
	}, opts...)
	if err != nil {
		return nil, err
	}
	claims, ok := token.Claims.(*Claims)
	if !ok || !token.Valid {
		return nil, errors.New("auth: invalid token")
	}
	return claims, nil
}
