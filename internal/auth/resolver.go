package auth

import (
	"errors"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
)

// NewPrincipalResolver builds the rbac PrincipalResolver from an
// echo-jwt-validated access token and the principal cache. Banned users are
// rejected with 403 auth.account_banned via an api.Error that AuthN passes through.
func NewPrincipalResolver(principals *PrincipalCache) rbacecho.PrincipalResolver {
	return func(c *echo.Context) (*rbac.Principal, error) {
		token, err := echo.ContextGet[*jwt.Token](c, "user")
		if err != nil {
			return nil, err
		}
		claims, ok := token.Claims.(*Claims)
		if !ok {
			return nil, errors.New("auth: unexpected claims type")
		}

		snap, err := principals.Get(c.Request().Context(), claims.UserID)
		if err != nil {
			return nil, err
		}
		if claims.Ver != snap.AuthVersion {
			return nil, ErrTokenRevoked
		}
		if snap.Banned {
			return nil, api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account banned")
		}
		if expiresAt, ok := snap.Sessions[claims.LoginSessionID]; !ok || expiresAt <= principals.nowMillis() {
			return nil, ErrTokenRevoked
		}
		return &rbac.Principal{UserID: claims.UserID, Bindings: snap.Bindings}, nil
	}
}
