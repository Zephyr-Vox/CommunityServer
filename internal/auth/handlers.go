package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/commandhttp"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// LoginHandler handles POST /api/v1/auth/local/login.
func LoginHandler(svc *AuthService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var req loginRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}

		result, err := svc.Login(c.Request().Context(), req.Username, req.Password, req.DeviceID)
		if err != nil {
			switch {
			case errors.Is(err, ErrMethodDisabled):
				return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
			case errors.Is(err, ErrInvalidCredentials):
				return api.NewError(api.CodeInvalidCredentials, http.StatusUnauthorized, "invalid credentials")
			case errors.Is(err, ErrUserBanned):
				return api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account banned")
			default:
				return err
			}
		}

		return api.OK(c, http.StatusOK, loginResponse{
			tokenResponse: tokenResponse{
				AccessToken:       result.AccessToken,
				RefreshToken:      result.RefreshToken,
				AccessExpiresInMS: result.AccessExpiresInMS,
				AccessExpiresAt:   result.AccessExpiresAt,
				ServerTime:        result.ServerTime,
			},
			User: newUserResponse(result.User),
		})
	}
}

// ZephyrPassLoginHandler handles POST /api/v1/auth/zephyrpass/login.
func ZephyrPassLoginHandler(svc *ZephyrPassService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var req zephyrPassLoginRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		result, err := svc.Login(c.Request().Context(), req.Ticket, req.DeviceID, req.Invite)
		if err != nil {
			return mapAuthError(err)
		}
		return api.OK(c, http.StatusOK, loginResponse{
			tokenResponse: tokenResponse{
				AccessToken:       result.AccessToken,
				RefreshToken:      result.RefreshToken,
				AccessExpiresInMS: result.AccessExpiresInMS,
				AccessExpiresAt:   result.AccessExpiresAt,
				ServerTime:        result.ServerTime,
			},
			User: newUserResponse(result.User),
		})
	}
}

// SyncProfileHandler handles POST /api/v1/me/profile/sync for ZephyrPass-backed
// accounts so online clients can push fresh profile snapshots silently.
func SyncProfileHandler(svc *ZephyrPassService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		var req syncProfileRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		user, err := svc.SyncProfile(c.Request().Context(), p.UserID, req.Ticket)
		if err != nil {
			return mapAuthError(err)
		}
		return api.OK(c, http.StatusOK, newUserResponse(user))
	})
}

// mapAuthError translates shared ZephyrPass/auth sentinel errors to Protocol v1 HTTP errors.
func mapAuthError(err error) error {
	switch {
	case errors.Is(err, ErrMethodDisabled):
		return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
	case errors.Is(err, ErrManagedExternally):
		return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
	case errors.Is(err, ErrRemoteAccountUnavailable):
		return api.NewError(api.CodeRemoteAccountUnavailable, http.StatusForbidden, "remote account unavailable")
	case errors.Is(err, ErrUserBanned):
		return api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account banned")
	case errors.Is(err, ErrInviteRequired):
		return api.NewError(api.CodeInviteRequired, http.StatusBadRequest, "invite code required")
	case errors.Is(err, ErrInvalidInvite):
		return api.NewError(api.CodeInviteInvalid, http.StatusBadRequest, "invalid invite code")
	case errors.Is(err, ErrTicketExpired):
		return api.NewError(api.CodeTicketExpired, http.StatusUnauthorized, "zephyrpass ticket expired")
	case errors.Is(err, ErrTicketInvalid):
		return api.NewError(api.CodeTicketInvalid, http.StatusUnauthorized, "invalid zephyrpass ticket")
	case errors.Is(err, ErrTokenRevoked):
		return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "session revoked")
	case errors.Is(err, store.ErrNotFound):
		return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "user not found")
	default:
		return err
	}
}

// RefreshHandler handles POST /api/v1/auth/refresh. It requires an
// Idempotency-Key header so transient response loss can be retried safely
// within the 30-second rotation grace window without tripping reuse detection.
func RefreshHandler(svc *AuthService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req refreshRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}

		pair, err := svc.Refresh(c.Request().Context(), req.RefreshToken, key)
		if err != nil {
			switch {
			case errors.Is(err, ErrMethodDisabled):
				return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
			case errors.Is(err, ErrRemoteAccountUnavailable):
				return api.NewError(api.CodeRemoteAccountUnavailable, http.StatusForbidden, "remote account unavailable")
			case errors.Is(err, ErrRefreshReused):
				return api.NewError(api.CodeRefreshReused, http.StatusUnauthorized, "refresh token reused")
			case errors.Is(err, ErrInvalidRefresh):
				return api.NewError(api.CodeRefreshInvalid, http.StatusUnauthorized, "invalid refresh token")
			case errors.Is(err, ErrUserBanned):
				return api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account banned")
			default:
				return err
			}
		}
		return api.OK(c, http.StatusOK, tokenResponse{
			AccessToken:       pair.AccessToken,
			RefreshToken:      pair.RefreshToken,
			AccessExpiresInMS: pair.AccessExpiresInMS,
			AccessExpiresAt:   pair.AccessExpiresAt,
			ServerTime:        pair.ServerTime,
		})
	}
}

// LogoutHandler handles POST /api/v1/auth/logout. Callers may supply either
// refresh_token in the JSON body or an Authorization Bearer access token.
// Success returns 204 with no body.
func LogoutHandler(svc *AuthService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		var req logoutRequest
		if c.Request().Body != nil {
			raw, err := io.ReadAll(io.LimitReader(c.Request().Body, 16*1024))
			if err != nil {
				return api.NewError(api.CodeMalformedRequest, http.StatusBadRequest, "malformed request")
			}
			if len(strings.TrimSpace(string(raw))) > 0 {
				if err := json.Unmarshal(raw, &req); err != nil {
					return api.NewError(api.CodeMalformedRequest, http.StatusBadRequest, "malformed request")
				}
			}
		}
		if req.RefreshToken != "" {
			if err := svc.Logout(c.Request().Context(), req.RefreshToken); err != nil {
				return err
			}
			return api.NoContent(c, http.StatusNoContent)
		}
		if token, ok := bearerToken(c.Request().Header.Get("Authorization")); ok {
			if err := svc.LogoutByAccessToken(c.Request().Context(), token); err != nil {
				return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
			}
			return api.NoContent(c, http.StatusNoContent)
		}
		return api.InvalidField("refresh_token", "refresh_token or Authorization bearer token is required")
	}
}

// bearerToken extracts the token part from an HTTP Authorization Bearer header.
func bearerToken(header string) (string, bool) {
	if len(header) <= len("Bearer ") || !strings.EqualFold(header[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(header[len("Bearer "):])
	return token, token != ""
}

// RegisterHandler handles POST /api/v1/auth/local/register. It never issues tokens:
// the client signs in afterwards with the same credentials.
func RegisterHandler(svc *RegisterService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req registerRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		installation, err := svc.stores.Installation.Get(c.Request().Context())
		if err != nil {
			return err
		}
		identity, err := realtime.NewRegistrationHTTPCommandIdentity(installation.InstallationID, http.MethodPost, "/api/v1/auth/local/register", req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareRegistrationHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			user, ok := value.(*db.User)
			if !ok {
				return realtime.HTTPMutationResponse{}, errors.New("auth: invalid register response")
			}
			return realtime.HTTPMutationResponse{Status: http.StatusCreated, Data: newUserResponse(user)}, nil
		})

		user, err := svc.Register(ctx, req.Username, req.Password, req.Nickname, req.Invite)
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrMethodDisabled):
				return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
			case errors.Is(err, ErrInvalidInvite):
				return api.NewError(api.CodeInviteInvalid, http.StatusBadRequest, "invalid invite code")
			case errors.Is(err, ErrUsernameTaken):
				return api.NewError(api.CodeUsernameTaken, http.StatusConflict, "username already taken")
			default:
				return err
			}
		}
		setAccountStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusCreated, newUserResponse(user))
	}
}

// ActivateHandler handles POST /api/v1/admin/activate/local. It is intentionally
// unauthenticated: the endpoint exists precisely before any account does.
func ActivateHandler(mgr *ActivationManager) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req activateRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}

		result, err := mgr.Activate(c.Request().Context(), key, req.Code, req.Username, req.Password, req.Nickname)
		if err != nil {
			return mapActivationError(err)
		}
		return respondActivation(c, result)
	}
}

// ActivateZephyrPassHandler handles POST /api/v1/admin/activate/zephyrpass.
func ActivateZephyrPassHandler(mgr *ActivationManager) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req activateZephyrPassRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		result, err := mgr.ActivateZephyrPass(c.Request().Context(), key, req.Code, req.Ticket, req.DeviceID)
		if err != nil {
			return mapActivationError(err)
		}
		return respondActivation(c, result)
	}
}

// mapActivationError translates activation errors to Protocol v1 HTTP responses.
func mapActivationError(err error) error {
	switch {
	case errors.Is(err, ErrMethodDisabled):
		return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
	case errors.Is(err, ErrInvalidActivationCode):
		return api.NewError(api.CodeActivationInvalid, http.StatusForbidden, "invalid activation code")
	case errors.Is(err, ErrOwnerAlreadyExists):
		return api.NewError(api.CodeOwnerAlreadyExists, http.StatusConflict, "owner already exists")
	case errors.Is(err, ErrTicketExpired):
		return api.NewError(api.CodeTicketExpired, http.StatusUnauthorized, "zephyrpass ticket expired")
	case errors.Is(err, ErrTicketInvalid):
		return api.NewError(api.CodeTicketInvalid, http.StatusUnauthorized, "invalid zephyrpass ticket")
	case errors.Is(err, ErrRemoteAccountUnavailable):
		return api.NewError(api.CodeRemoteAccountUnavailable, http.StatusForbidden, "remote account unavailable")
	case errors.Is(err, realtime.ErrIdempotencyMismatch):
		return api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	case errors.Is(err, ErrActivationIdempotencyKey):
		return api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	default:
		return err
	}
}

// respondActivation writes state headers and the 201 user response shared by both activation endpoints.
func respondActivation(c *echo.Context, result ActivationResult) error {
	if result.SyncRequired {
		c.Response().Header().Set("X-Zephyr-Command-ID", strconv.FormatInt(result.CommandID, 10))
		c.Response().Header().Set("X-Zephyr-Sync-Required", "true")
	} else {
		commandhttp.SetStateCommandHeaders(c, result.CommandID, result.Checkpoint, result.StateCursor)
	}
	return api.OK(c, http.StatusCreated, newUserResponse(result.User))
}

// InviteCreateHandler handles POST /api/v1/admin/invites. The route must be
// mounted behind AuthN and Require(invite.manage).
func InviteCreateHandler(svc *InviteService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req inviteCreateRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/admin/invites", nil, nil, req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			res, ok := value.(*InviteCreateResult)
			if !ok || res == nil || res.Invite == nil {
				return realtime.HTTPMutationResponse{}, errors.New("auth: invalid invite create response")
			}
			return realtime.HTTPMutationResponse{
				Status: http.StatusCreated,
				Data:   inviteCreateResponse{Code: res.Code, Invite: newInviteResponse(res.Invite)},
			}, nil
		})

		code, inv, err := svc.Create(ctx, p.UserID, req.Role, req.Uses, optionalInt64(req.ExpiresAt))
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrUnknownRole):
				return api.NewError(api.CodeRoleNotFound, http.StatusBadRequest, "unknown role")
			case errors.Is(err, ErrInvalidExpiry):
				return api.InvalidField("expires_at", "must be in the future")
			case errors.Is(err, ErrPermissionRequired):
				return echo.ErrForbidden
			default:
				return err
			}
		}
		setAccountStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusCreated, inviteCreateResponse{
			Code:   code,
			Invite: newInviteResponse(inv),
		})
	})
}

// MeHandler handles GET /api/v1/me. It returns the authenticated user's
// profile plus the deduplicated, sorted effective permissions. The route must
// be mounted behind AuthN; no specific permission is required.
func MeHandler(users *store.UserStore, authz *rbac.Authorizer) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		user, err := users.GetUserByID(c.Request().Context(), p.UserID)
		if errors.Is(err, store.ErrNotFound) {
			return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "user not found")
		}
		if err != nil {
			return err
		}
		perms, err := authz.Permissions(c.Request().Context(), *p)
		if err != nil {
			return err
		}
		permissionStrings := make([]string, len(perms))
		for i, perm := range perms {
			permissionStrings[i] = string(perm)
		}
		return api.OK(c, http.StatusOK, meResponse{
			userResponse: newUserResponse(user),
			AuthSource:   user.AuthSource,
			Permissions:  permissionStrings,
		})
	})
}

// ListUsersHandler handles GET /api/v1/users. The route must be mounted
// behind AuthN and Require(user.read).
func ListUsersHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		limit, offset, err := parsePagination(c)
		if err != nil {
			return api.InvalidField("limit", "invalid limit or offset")
		}
		users, total, err := svc.List(c.Request().Context(), limit, offset)
		if err != nil {
			return err
		}
		resp := make([]userDetailResponse, 0, len(users))
		for i := range users {
			resp = append(resp, newUserDetailResponse(&users[i]))
		}
		return api.OK(c, http.StatusOK, api.NewPage(resp, limit, offset, total))
	})
}

// GetUserHandler handles GET /api/v1/users/:id. The route must be mounted
// behind AuthN and Require(user.read).
func GetUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		user, err := svc.Get(c.Request().Context(), id)
		if errors.Is(err, ErrManagedExternally) {
			return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
		}
		if errors.Is(err, store.ErrNotFound) {
			return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
		}
		if err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, newUserDetailResponse(user))
	})
}

// UpdateUserHandler handles PATCH /api/v1/users/:id. The route must be
// mounted behind AuthN and checks user.update inside the sequencer.
func UpdateUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		var req updateProfileRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.Nickname == nil || strings.TrimSpace(*req.Nickname) == "" {
			return api.InvalidField("nickname", "at least one field must be provided")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPatch, "/api/v1/users/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			user, ok := value.(*db.User)
			if !ok {
				return realtime.HTTPMutationResponse{}, errors.New("auth: invalid profile response")
			}
			return realtime.HTTPMutationResponse{Status: http.StatusOK, Data: newUserResponse(user)}, nil
		})
		user, err := svc.UpdateManagedProfile(ctx, p.UserID, id, *req.Nickname)
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		if errors.Is(err, ErrManagedExternally) {
			return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
		}
		if errors.Is(err, store.ErrNotFound) {
			return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
		}
		if errors.Is(err, ErrPermissionRequired) {
			return echo.ErrForbidden
		}
		if err != nil {
			return err
		}
		setAccountStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, newUserResponse(user))
	})
}

// ResetUserPasswordHandler handles POST /api/v1/users/:id/password. The
// route must be mounted behind AuthN and checks user.update inside the sequencer.
func ResetUserPasswordHandler(svc *AuthService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		var req resetPasswordRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/users/:id/password", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.ResetPassword(ctx, p.UserID, id, req.Password); err != nil {
			if errors.Is(err, ErrManagedExternally) {
				return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
			}
			if errors.Is(err, store.ErrNotFound) {
				return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
			}
			if errors.Is(err, ErrOwnerProtected) {
				return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "owner is protected")
			}
			if errors.Is(err, ErrPermissionRequired) {
				return echo.ErrForbidden
			}
			return err
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// KickUserHandler handles POST /api/v1/users/:id/kick. The route must be
// mounted behind AuthN and checks user.kick inside the sequencer.
func KickUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/users/:id/kick", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Kick(ctx, p.UserID, id); err != nil {
			switch {
			case errors.Is(err, ErrSelfAction):
				return api.NewError(api.CodeUserSelfAction, http.StatusBadRequest, "cannot kick yourself")
			case errors.Is(err, store.ErrNotFound):
				return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
			case errors.Is(err, ErrOwnerProtected):
				return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "owner is protected")
			case errors.Is(err, ErrPermissionRequired):
				return echo.ErrForbidden
			default:
				return err
			}
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// BanUserHandler handles POST /api/v1/users/:id/ban. The route must be
// mounted behind AuthN and checks user.update inside the sequencer.
func BanUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/users/:id/ban", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Ban(ctx, p.UserID, id); err != nil {
			switch {
			case errors.Is(err, ErrSelfAction):
				return api.NewError(api.CodeUserSelfAction, http.StatusBadRequest, "cannot ban yourself")
			case errors.Is(err, store.ErrNotFound):
				return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
			case errors.Is(err, ErrOwnerProtected):
				return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "owner is protected")
			case errors.Is(err, ErrPermissionRequired):
				return echo.ErrForbidden
			default:
				return err
			}
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// UnbanUserHandler handles POST /api/v1/users/:id/unban. The route must be
// mounted behind AuthN and checks user.update inside the sequencer.
func UnbanUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/users/:id/unban", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Unban(ctx, p.UserID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
			}
			if errors.Is(err, ErrPermissionRequired) {
				return echo.ErrForbidden
			}
			return err
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// DeleteUserHandler handles DELETE /api/v1/users/:id. The route must be
// mounted behind AuthN and checks user.delete inside the sequencer.
func DeleteUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodDelete, "/api/v1/users/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Delete(ctx, p.UserID, id); err != nil {
			switch {
			case errors.Is(err, ErrSelfAction):
				return api.NewError(api.CodeUserSelfAction, http.StatusBadRequest, "cannot delete yourself")
			case errors.Is(err, store.ErrNotFound):
				return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
			case errors.Is(err, ErrOwnerProtected):
				return api.NewError(api.CodeProtectedTarget, http.StatusForbidden, "owner is protected")
			case errors.Is(err, ErrPermissionRequired):
				return echo.ErrForbidden
			default:
				return err
			}
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// MeProfileHandler handles PATCH /api/v1/me. The route must be mounted behind
// AuthN; no specific permission is required.
func MeProfileHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req updateProfileRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		if req.Nickname == nil || strings.TrimSpace(*req.Nickname) == "" {
			return api.InvalidField("nickname", "at least one field must be provided")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPatch, "/api/v1/me", nil, nil, req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			user, ok := value.(*db.User)
			if !ok {
				return realtime.HTTPMutationResponse{}, errors.New("auth: invalid profile response")
			}
			return realtime.HTTPMutationResponse{Status: http.StatusOK, Data: newUserResponse(user)}, nil
		})
		user, err := svc.UpdateProfile(ctx, p.UserID, *req.Nickname)
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		if errors.Is(err, ErrManagedExternally) {
			return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
		}
		if err != nil {
			return err
		}
		setAccountStateHeaders(c, state)
		return commandhttp.OK(c, http.StatusOK, newUserResponse(user))
	})
}

// MePasswordHandler handles POST /api/v1/me/password. The route must be
// mounted behind AuthN; no specific permission is required.
func MePasswordHandler(svc *AuthService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req changeOwnPasswordRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v1/me/password", nil, nil, req)
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.ChangeOwnPassword(ctx, p.UserID, req.OldPassword, req.NewPassword); err != nil {
			if errors.Is(err, ErrManagedExternally) {
				return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
			}
			if errors.Is(err, ErrWrongPassword) {
				return api.NewError(api.CodeInvalidPassword, http.StatusBadRequest, "wrong current password")
			}
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, ErrInvalidCredentials) {
				return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
			}
			return err
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// InviteListHandler handles GET /api/v1/admin/invites. The route must be
// mounted behind AuthN and Require(invite.manage).
func InviteListHandler(svc *InviteService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		limit, offset, err := parsePagination(c)
		if err != nil {
			return api.InvalidField("limit", "invalid limit or offset")
		}
		invites, total, err := svc.List(c.Request().Context(), limit, offset)
		if err != nil {
			return err
		}
		resp := make([]inviteResponse, 0, len(invites))
		for i := range invites {
			resp = append(resp, newInviteResponse(&invites[i]))
		}
		return api.OK(c, http.StatusOK, api.NewPage(resp, limit, offset, total))
	})
}

// InviteDeleteHandler handles DELETE /api/v1/admin/invites/:id. The route
// must be mounted behind AuthN and Require(invite.manage).
func InviteDeleteHandler(svc *InviteService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodDelete, "/api/v1/admin/invites/:id", []realtime.CanonicalField{{Name: "id", Value: strconv.FormatInt(id, 10)}}, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAccountHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = withAccountResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Delete(ctx, p.UserID, id); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return api.NewError(api.CodeInviteNotFound, http.StatusNotFound, "invite not found")
			}
			if errors.Is(err, ErrPermissionRequired) {
				return echo.ErrForbidden
			}
			return err
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		setAccountStateHeaders(c, state)
		return api.NoContent(c, http.StatusNoContent)
	})
}

// idempotencyKey validates the single retry key required by every sequenced
// authenticated account mutation and token refresh.
func idempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// prepareAccountHTTPMutation performs completed durable replay before account
// authorization and returns a request-local state carrier for the new command.
func prepareAccountHTTPMutation(c *echo.Context, runtime *StateMutationRuntime, key string, identity realtime.HTTPCommandIdentity) (context.Context, *realtime.HTTPMutationState, bool, error) {
	if runtime == nil {
		return c.Request().Context(), nil, false, nil
	}
	command, err := realtime.NewHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, nil, false, err
	}
	ctx, replay, found, err := runtime.PrepareHTTPMutation(c.Request().Context(), command)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, nil, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, nil, false, err
	}
	if found {
		return nil, nil, true, commandhttp.ReplayDurable(c, replay)
	}
	state := &realtime.HTTPMutationState{}
	return realtime.WithHTTPMutationState(ctx, state), state, false, nil
}

// prepareRegistrationHTTPMutation performs completed replay for registration,
// whose installation-scoped identity is established before a principal exists.
func prepareRegistrationHTTPMutation(c *echo.Context, runtime *StateMutationRuntime, key string, identity realtime.RegistrationCommandIdentity) (context.Context, *realtime.HTTPMutationState, bool, error) {
	if runtime == nil {
		return c.Request().Context(), nil, false, nil
	}
	command, err := realtime.NewRegistrationHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, nil, false, err
	}
	ctx, replay, found, err := runtime.PrepareRegistrationHTTPMutation(c.Request().Context(), command)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, nil, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, nil, false, err
	}
	if found {
		return nil, nil, true, commandhttp.ReplayDurable(c, replay)
	}
	state := &realtime.HTTPMutationState{}
	return realtime.WithHTTPMutationState(ctx, state), state, false, nil
}

// withAccountResponseBuilder binds the endpoint's stable response shape to a
// request so the account runtime can persist it in the same transaction.
func withAccountResponseBuilder(ctx context.Context, builder realtime.HTTPMutationResponseBuilder) context.Context {
	return realtime.WithHTTPMutationResponseBuilder(ctx, builder)
}

// setAccountStateHeaders exposes the checkpoint and cursor returned by the
// exact StatePublication for one account command.
func setAccountStateHeaders(c *echo.Context, state *realtime.HTTPMutationState) {
	if state != nil {
		commandhttp.SetStateCommandHeaders(c, state.CommandID, state.Checkpoint, state.StateCursor)
	}
}
