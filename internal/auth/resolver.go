package auth

import (
	"errors"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/store"
)

// NewPrincipalResolver builds the rbac PrincipalResolver from an
// echo-jwt-validated access token and the principal cache. When expectedIssuer
// is non-empty, tokens from any other issuer are rejected as unauthorized.
// Banned users are rejected with 403 auth.account_banned via an api.Error.
func NewPrincipalResolver(principals *PrincipalCache, expectedIssuer string) rbacecho.PrincipalResolver {
	return func(c *echo.Context) (*rbac.Principal, error) {
		token, err := echo.ContextGet[*jwt.Token](c, "user")
		if err != nil {
			return nil, err
		}
		claims, ok := token.Claims.(*Claims)
		if !ok {
			return nil, errors.New("auth: unexpected claims type")
		}
		if expectedIssuer != "" && claims.Issuer != expectedIssuer {
			return nil, ErrInvalidAccessClaims
		}

		snap, err := principals.Get(c.Request().Context(), claims.UserID)
		if err != nil {
			return nil, err
		}
		if claims.Ver != snap.AuthVersion {
			return nil, ErrTokenRevoked
		}
		if !principals.AllowsAuthSource(snap.AuthSource) {
			return nil, api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
		}
		if snap.Banned {
			return nil, api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account banned")
		}
		if snap.AuthSource == store.AuthSourceZephyrPass && snap.RemoteStatus != "active" {
			return nil, api.NewError(api.CodeRemoteAccountUnavailable, http.StatusForbidden, "remote account unavailable")
		}
		if expiresAt, ok := snap.Sessions[claims.LoginSessionID]; !ok || expiresAt <= principals.nowMillis() {
			return nil, ErrTokenRevoked
		}
		return &rbac.Principal{UserID: claims.UserID, Bindings: snap.Bindings}, nil
	}
}
