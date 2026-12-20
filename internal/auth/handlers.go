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

// LoginHandler handles POST /api/v2/auth/local/login.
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

		return api.OK(c, http.StatusOK, newLoginResponse(&result.TokenPair, result.User))
	}
}

// ZephyrPassLoginHandler handles POST /api/v2/auth/zephyrpass/login.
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
		return api.OK(c, http.StatusOK, newLoginResponse(&result.TokenPair, result.User))
	}
}

// SyncProfileHandler handles POST /api/v2/me/profile/sync for ZephyrPass-backed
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
		return api.OK(c, http.StatusOK, NewUserAccount(user))
	})
}

// mapAuthError translates shared ZephyrPass/auth sentinel errors to Protocol v2 HTTP errors.
func mapAuthError(err error) error {
	switch {
	case errors.Is(err, ErrMethodDisabled):
		return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
	case errors.Is(err, ErrManagedExternally):
		return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "account managed by zephyrpass")
	case errors.Is(err, ErrManagedLocally):
		return api.NewError(api.CodeManagedLocally, http.StatusForbidden, "account managed locally")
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

// RefreshHandler handles POST /api/v2/auth/refresh. It requires an
// Idempotency-Key header so transient response loss can be retried safely
// within the 30-second SQLite rotation grace window without tripping reuse detection.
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

// LogoutHandler handles POST /api/v2/auth/logout. Callers may supply either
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

// RegisterHandler handles POST /api/v2/auth/local/register. It creates the
// account and issues a fresh session token pair for device_id in 1 RTT.
// Durable idempotency persists only a non-secret user_id reference and re-issues
// a fresh session on replay.
func RegisterHandler(svc *RegisterService, authSvc *AuthService) echo.HandlerFunc {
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
		identity, err := realtime.NewRegistrationHTTPCommandIdentity(installation.InstallationID, http.MethodPost, "/api/v2/auth/local/register", req)
		if err != nil {
			return err
		}
		ctx, state, replay, found, err := prepareRegistrationHTTPMutation(c, svc.runtime, key, identity)
		if err != nil {
			return err
		}
		if found {
			return respondRegistrationReplay(c, svc.stores.Users, authSvc, replay, req.DeviceID)
		}
		ctx = withAccountResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			user, ok := value.(*db.User)
			if !ok {
				return realtime.HTTPMutationResponse{}, errors.New("auth: invalid register response")
			}
			return realtime.HTTPMutationResponse{
				Status: http.StatusCreated,
				Data:   storedUserRef{UserID: strconv.FormatInt(user.ID, 10)},
			}, nil
		})

		user, err := svc.Register(ctx, req.Username, req.Password, req.Nickname, req.Invite)
		if state != nil && state.Replay != nil {
			return respondRegistrationReplay(c, svc.stores.Users, authSvc, *state.Replay, req.DeviceID)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrMethodDisabled):
				return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
			case errors.Is(err, ErrInviteRequired):
				return api.NewError(api.CodeInviteRequired, http.StatusBadRequest, "invite code required")
			case errors.Is(err, ErrInvalidInvite):
				return api.NewError(api.CodeInviteInvalid, http.StatusBadRequest, "invalid invite code")
			case errors.Is(err, ErrUsernameTaken):
				return api.NewError(api.CodeUsernameTaken, http.StatusConflict, "username already taken")
			default:
				return err
			}
		}
		pair, err := authSvc.IssueSession(c.Request().Context(), user, req.DeviceID)
		if err != nil {
			return mapAuthError(err)
		}
		return api.OK(c, http.StatusCreated, newLoginResponse(pair, user))
	}
}

// respondRegistrationReplay handles a completed durable replay for 1-RTT
// registration: conflict replays are returned verbatim, while 201 replays load
// the stored non-secret user_id and mint a fresh session for deviceID.
func respondRegistrationReplay(c *echo.Context, users *store.UserStore, authSvc *AuthService, replay realtime.DurableReplay, deviceID string) error {
	if replay.Status != http.StatusCreated {
		return commandhttp.ReplayDurable(c, replay)
	}
	userID, err := parseStoredUserID(replay.Body)
	if err != nil {
		return err
	}
	user, err := users.GetUserByID(c.Request().Context(), userID)
	if err != nil {
		return mapAuthError(err)
	}
	pair, err := authSvc.IssueSession(c.Request().Context(), user, deviceID)
	if err != nil {
		return mapAuthError(err)
	}
	return api.OK(c, http.StatusCreated, newLoginResponse(pair, user))
}

// ActivateHandler handles POST /api/v2/admin/activate/local. It creates the
// first owner account and issues a fresh session token pair in 1 RTT.
func ActivateHandler(mgr *ActivationManager, authSvc *AuthService) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		var req activateRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}

		result, err := mgr.Activate(c.Request().Context(), key, req.Code, req.Username, req.Password, req.Nickname, req.DeviceID)
		if err != nil {
			return mapActivationError(err)
		}
		pair, err := authSvc.IssueSession(c.Request().Context(), result.User, req.DeviceID)
		if err != nil {
			return mapAuthError(err)
		}
		return api.OK(c, http.StatusCreated, newLoginResponse(pair, result.User))
	}
}

// ActivateZephyrPassHandler handles POST /api/v2/admin/activate/zephyrpass. It
// creates the first owner from a verified ZephyrPass ticket and issues a fresh
// session token pair in 1 RTT.
func ActivateZephyrPassHandler(mgr *ActivationManager, authSvc *AuthService) echo.HandlerFunc {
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
		pair, err := authSvc.IssueSession(c.Request().Context(), result.User, req.DeviceID)
		if err != nil {
			return mapAuthError(err)
		}
		return api.OK(c, http.StatusCreated, newLoginResponse(pair, result.User))
	}
}

// mapActivationError translates activation errors to Protocol v2 HTTP responses.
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

// ServerProfileInfo supplies the current server identity and display metadata
// returned by GET /api/v2/servers.
type ServerProfileInfo struct {
	ID       string
	Name     string
	Icon     *string
	IconHash *string
}

// ServersHandler handles GET /api/v2/servers. CommunityServer hosts exactly one
// community whose server_id equals its persisted installation_id.
func ServersHandler(profile func(context.Context) (ServerProfileInfo, error), users *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		if profile == nil {
			return api.NewError(api.CodeInternal, http.StatusInternalServerError, "server profile unavailable")
		}
		if _, err := api.ParseLimit(c.QueryParam("limit")); err != nil {
			return err
		}
		_, hasCursor, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		if hasCursor {
			return api.OK(c, http.StatusOK, api.NewPage([]ServerSummary{}, "", 1))
		}
		info, err := profile(c.Request().Context())
		if err != nil {
			return err
		}
		roles, err := users.ServerRoles(c.Request().Context(), p.UserID)
		if err != nil {
			return err
		}
		if roles == nil {
			roles = []string{}
		}
		items := []ServerSummary{{
			ID:       info.ID,
			Name:     info.Name,
			Icon:     info.Icon,
			IconHash: info.IconHash,
			RoleKeys: roles,
		}}
		return api.OK(c, http.StatusOK, api.NewPage(items, "", 1))
	})
}

// MeHandler handles GET /api/v2/me. It returns the authenticated user's
// account-level UserAccount DTO; per-server roles and permissions are returned
// by GET /api/v2/servers/:server_id/me.
func MeHandler(users *store.UserStore) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		user, err := users.GetUserByID(c.Request().Context(), p.UserID)
		if errors.Is(err, store.ErrNotFound) {
			return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "user not found")
		}
		if err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, NewUserAccount(user))
	})
}

// InviteCreateHandler handles POST /api/v2/servers/:server_id/invites.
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
		maxUses := int64(1)
		if req.MaxUses != nil {
			if *req.MaxUses <= 0 {
				return api.InvalidField("max_uses", "must be a positive integer")
			}
			maxUses = *req.MaxUses
		}
		if req.DurationMS != nil && *req.DurationMS <= 0 {
			return api.InvalidField("duration_ms", "must be a positive integer")
		}
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/invites",
			serverPathFields(c),
			nil,
			req,
		)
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

		code, inv, err := svc.Create(ctx, p.UserID, req.RoleKey, maxUses, req.DurationMS)
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrUnknownRole):
				return api.NewError(api.CodeRoleNotFound, http.StatusBadRequest, "unknown role")
			case errors.Is(err, ErrInvalidDuration):
				return api.InvalidField("duration_ms", "must be a positive integer")
			case errors.Is(err, ErrPermissionRequired):
				return echo.ErrForbidden
			default:
				return err
			}
		}
		return commandhttp.OK(c, http.StatusCreated, inviteCreateResponse{
			Code:   code,
			Invite: newInviteResponse(inv),
		})
	})
}

// InviteListHandler handles GET /api/v2/servers/:server_id/invites.
func InviteListHandler(svc *InviteService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		invites, nextCursorID, total, err := svc.List(c.Request().Context(), cursorID, limit)
		if err != nil {
			return err
		}
		resp := make([]inviteResponse, 0, len(invites))
		for i := range invites {
			resp = append(resp, newInviteResponse(&invites[i]))
		}
		var nextCursor string
		if nextCursorID > 0 {
			nextCursor = api.EncodeIDCursor(nextCursorID)
		}
		return api.OK(c, http.StatusOK, api.NewPage(resp, nextCursor, total))
	})
}

// InviteDeleteHandler handles DELETE /api/v2/servers/:server_id/invites/:id.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/invites/:id",
			serverAndIDPathFields(c, id),
			nil,
			struct{}{},
		)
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// ListUsersHandler handles GET /api/v2/servers/:server_id/users.
func ListUsersHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		limit, err := api.ParseLimit(c.QueryParam("limit"))
		if err != nil {
			return err
		}
		cursorID, _, err := api.DecodeIDCursor(c.QueryParam("cursor"))
		if err != nil {
			return err
		}
		users, nextCursorID, total, err := svc.List(c.Request().Context(), cursorID, limit)
		if err != nil {
			return err
		}
		resp := make([]userDetailResponse, 0, len(users))
		for i := range users {
			resp = append(resp, newUserDetailResponse(&users[i]))
		}
		var nextCursor string
		if nextCursorID > 0 {
			nextCursor = api.EncodeIDCursor(nextCursorID)
		}
		return api.OK(c, http.StatusOK, api.NewPage(resp, nextCursor, total))
	})
}

// GetUserHandler handles GET /api/v2/servers/:server_id/users/:id.
func GetUserHandler(svc *UserService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, _ *rbac.Principal) error {
		id, err := parsePathID(c)
		if err != nil {
			return api.InvalidField("id", "must be a positive integer")
		}
		user, err := svc.Get(c.Request().Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			return api.NewError(api.CodeUserNotFound, http.StatusNotFound, "user not found")
		}
		if err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, newUserDetailResponse(user))
	})
}

// UpdateUserHandler handles PATCH /api/v2/servers/:server_id/users/:id.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPatch,
			"/api/v2/servers/:server_id/users/:id",
			serverAndIDPathFields(c, id),
			nil,
			req,
		)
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
			return realtime.HTTPMutationResponse{Status: http.StatusOK, Data: NewUserAccount(user)}, nil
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
		return commandhttp.OK(c, http.StatusOK, NewUserAccount(user))
	})
}

// ResetUserPasswordHandler handles POST /api/v2/servers/:server_id/users/:id/password.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/users/:id/password",
			serverAndIDPathFields(c, id),
			nil,
			req,
		)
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
		if err := svc.ResetPassword(ctx, p.UserID, id, req.NewPassword); err != nil {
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// KickUserHandler handles POST /api/v2/servers/:server_id/users/:id/kick.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/users/:id/kick",
			serverAndIDPathFields(c, id),
			nil,
			struct{}{},
		)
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// BanUserHandler handles POST /api/v2/servers/:server_id/users/:id/ban.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/users/:id/ban",
			serverAndIDPathFields(c, id),
			nil,
			struct{}{},
		)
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// UnbanUserHandler handles POST /api/v2/servers/:server_id/users/:id/unban.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodPost,
			"/api/v2/servers/:server_id/users/:id/unban",
			serverAndIDPathFields(c, id),
			nil,
			struct{}{},
		)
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// DeleteUserHandler handles DELETE /api/v2/servers/:server_id/users/:id.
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
		identity, err := realtime.NewHTTPCommandIdentity(
			p.UserID,
			http.MethodDelete,
			"/api/v2/servers/:server_id/users/:id",
			serverAndIDPathFields(c, id),
			nil,
			struct{}{},
		)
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// MeProfileHandler handles PATCH /api/v2/me.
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
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPatch, "/api/v2/me", nil, nil, req)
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
			return realtime.HTTPMutationResponse{Status: http.StatusOK, Data: NewUserAccount(user)}, nil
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
		return commandhttp.OK(c, http.StatusOK, NewUserAccount(user))
	})
}

// MePasswordHandler handles POST /api/v2/me/password.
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
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v2/me/password", nil, nil, req)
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
		if err := svc.ChangeOwnPassword(ctx, p.UserID, req.CurrentPassword, req.NewPassword); err != nil {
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
		return api.NoContent(c, http.StatusNoContent)
	})
}

// serverPathFields extracts the server_id path field when present.
func serverPathFields(c *echo.Context) []realtime.CanonicalField {
	if sid := c.Param("server_id"); sid != "" {
		return []realtime.CanonicalField{{Name: "server_id", Value: sid}}
	}
	return nil
}

// serverAndIDPathFields returns canonical path fields for server-scoped :id routes.
func serverAndIDPathFields(c *echo.Context, id int64) []realtime.CanonicalField {
	fields := serverPathFields(c)
	return append(fields, realtime.CanonicalField{Name: "id", Value: strconv.FormatInt(id, 10)})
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

// prepareRegistrationHTTPMutation performs completed durable lookup for
// registration without writing a response directly so the caller can mint a
// fresh session from the stored non-secret user_id reference.
func prepareRegistrationHTTPMutation(c *echo.Context, runtime *StateMutationRuntime, key string, identity realtime.RegistrationCommandIdentity) (context.Context, *realtime.HTTPMutationState, realtime.DurableReplay, bool, error) {
	if runtime == nil {
		return c.Request().Context(), nil, realtime.DurableReplay{}, false, nil
	}
	command, err := realtime.NewRegistrationHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, nil, realtime.DurableReplay{}, false, err
	}
	ctx, replay, found, err := runtime.PrepareRegistrationHTTPMutation(c.Request().Context(), command)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, nil, realtime.DurableReplay{}, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, nil, realtime.DurableReplay{}, false, err
	}
	if found {
		return nil, nil, replay, true, nil
	}
	state := &realtime.HTTPMutationState{}
	return realtime.WithHTTPMutationState(ctx, state), state, realtime.DurableReplay{}, false, nil
}

// withAccountResponseBuilder binds the endpoint's stable response shape to a
// request so the account runtime can persist it in the same transaction.
func withAccountResponseBuilder(ctx context.Context, builder realtime.HTTPMutationResponseBuilder) context.Context {
	return realtime.WithHTTPMutationResponseBuilder(ctx, builder)
}
