package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo-jwt/v5"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/image"
	"zephyr.vox/server/ce/internal/moderation"
	"zephyr.vox/server/ce/internal/rbac"
	rbaccontrol "zephyr.vox/server/ce/internal/rbac/control"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
)

// routes mounts every endpoint on e under /api/v1. Groups mirror URL prefixes
// only; each route declares the middleware it needs, so public routes are
// explicit rather than the default.
func (a *App) routes(e *echo.Echo) error {
	e.Use(a.commandAdmissionMiddleware())
	// Global access log: runs for matched routes and for unknown paths, so
	// 404s are visible too.
	e.Use(a.requestLogging())

	publicAvatar, err := a.objects.GetHandler(image.AvatarBucket)
	if err != nil {
		return err
	}

	jwtSecret := []byte(a.cfg.JWTSecret)
	jwtMW := echojwt.WithConfig(echojwt.Config{
		ParseTokenFunc: func(_ *echo.Context, tokenString string) (any, error) {
			claims, err := auth.ParseAccess(jwtSecret, tokenString)
			if err != nil {
				return nil, err
			}
			return &jwt.Token{Claims: claims, Valid: true}, nil
		},
		ErrorHandler: func(_ *echo.Context, err error) error {
			if errors.Is(err, jwt.ErrTokenExpired) {
				return api.NewError(api.CodeTokenExpired, http.StatusUnauthorized, "access token expired")
			}
			return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
		},
	})
	authnMW := rbacecho.AuthN(auth.NewPrincipalResolver(a.principals))
	authz := rbac.NewAuthorizer(a.stores.Roles)
	rbacSvc := rbaccontrol.NewService(a.stores, a.principals)
	rbacSvc.SetStateMutationGate(a.mutationGate)
	rbacSvc.SetVoiceRelayCoordinator(a.connections)
	rbacSvc.SetVoiceAccessLossPreparation(a.channels.PrepareVoiceAccessLoss)
	state, sequencer, ok := a.realtimeComponents()
	if !ok {
		return fmt.Errorf("server: RBAC command runtime unavailable")
	}
	rbacSvc.SetStateCommandRuntime(state, sequencer)
	rbacSvc.SetDurableIdempotency(a.durableCommands)
	if cursors, ok := a.syncStrategy.(realtime.StateCursorIssuer); ok {
		rbacSvc.SetStateCursorIssuer(cursors)
	}

	// authed wraps the standard authentication chain; extra middleware (e.g.
	// permission checks) runs after it.
	authed := func(extra ...echo.MiddlewareFunc) []echo.MiddlewareFunc {
		return append([]echo.MiddlewareFunc{jwtMW, authnMW}, extra...)
	}

	apiGroup := e.Group("/api/v1")
	apiGroup.GET("/avatars/:file", publicAvatar)
	apiGroup.GET("/metadata", realtime.MetadataHandlerWithProvider(func(ctx context.Context) (realtime.Metadata, error) {
		meta := a.metadata
		inst, err := a.stores.Installation.Get(ctx)
		if err != nil {
			return realtime.Metadata{}, err
		}
		meta.Auth.ActivationRequired = inst.Initialized == 0
		return meta, nil
	}))
	apiGroup.GET("/state/snapshot", realtime.SnapshotHandler(a.currentStateSync), authed()...)
	apiGroup.GET("/ws", realtime.WebSocketHandlerWithVoice(a.connectionAuthenticator(), a.connections, a.upgradeLimiter(), a.currentStateSync, a.connectionStatePublisher(), a.channels))
	apiGroup.GET("/groups", channel.ListGroupsHandler(a.channels), authed()...)
	apiGroup.POST("/groups", channel.CreateGroupHandler(a.channels), authed()...)
	apiGroup.GET("/groups/:id/access", channel.ListGroupAccessHandler(a.channels), authed()...)
	apiGroup.POST("/groups/:id/access", channel.AddGroupAccessHandler(a.channels), authed()...)
	apiGroup.DELETE("/groups/:id/access/:access_id", channel.DeleteGroupAccessHandler(a.channels), authed()...)
	apiGroup.GET("/groups/:id", channel.GetGroupHandler(a.channels), authed()...)
	apiGroup.PATCH("/groups/:id", channel.UpdateGroupHandler(a.channels), authed()...)
	apiGroup.DELETE("/groups/:id", channel.DeleteGroupHandler(a.channels), authed()...)
	apiGroup.GET("/channels", channel.ListChannelsHandler(a.channels), authed()...)
	apiGroup.POST("/channels", channel.CreateChannelHandler(a.channels), authed()...)
	apiGroup.GET("/channels/:id/access", channel.ListChannelAccessHandler(a.channels), authed()...)
	apiGroup.POST("/channels/:id/access", channel.AddChannelAccessHandler(a.channels), authed()...)
	apiGroup.DELETE("/channels/:id/access/:access_id", channel.DeleteChannelAccessHandler(a.channels), authed()...)
	apiGroup.GET("/channels/:id", channel.GetChannelHandler(a.channels), authed()...)
	apiGroup.PATCH("/channels/:id", channel.UpdateChannelHandler(a.channels), authed()...)
	apiGroup.DELETE("/channels/:id", channel.DeleteChannelHandler(a.channels), authed()...)
	apiGroup.GET("/mutes", moderation.ListHandler(a.moderation), authed()...)
	apiGroup.POST("/mutes", moderation.CreateHandler(a.moderation), authed()...)
	apiGroup.PATCH("/mutes/:id", moderation.UpdateHandler(a.moderation), authed()...)
	apiGroup.DELETE("/mutes/:id", moderation.DeleteHandler(a.moderation), authed()...)

	authGroup := apiGroup.Group("/auth")
	authGroup.POST("/local/register", auth.RegisterHandler(a.register), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/local/login", auth.LoginHandler(a.authSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/zephyrpass/login", auth.ZephyrPassLoginHandler(a.zpSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/refresh", auth.RefreshHandler(a.authSvc))
	authGroup.POST("/logout", auth.LogoutHandler(a.authSvc))

	me := apiGroup.Group("/me")
	me.GET("", auth.MeHandler(a.stores.Users, authz), authed()...)
	me.PATCH("", auth.MeProfileHandler(a.users), authed()...)
	me.POST("/avatar", image.UploadAvatarHandler(a.avatar), authed()...)
	me.DELETE("/avatar", image.DeleteAvatarHandler(a.avatar), authed()...)
	me.POST("/password", auth.MePasswordHandler(a.authSvc), authed()...)
	me.POST("/profile/sync", auth.SyncProfileHandler(a.zpSvc), authed()...)

	users := apiGroup.Group("/users")
	users.GET("", auth.ListUsersHandler(a.users), authed(rbacecho.Require(authz, rbac.PermUserRead))...)
	users.GET("/:id", auth.GetUserHandler(a.users), authed(rbacecho.Require(authz, rbac.PermUserRead))...)
	// Account mutations perform permission checks at sequencer dequeue. Keeping
	// only AuthN middleware here lets a completed idempotent replay happen
	// before current permission changes reject the original command's result.
	users.PATCH("/:id", auth.UpdateUserHandler(a.users), authed()...)
	users.POST("/:id/password", auth.ResetUserPasswordHandler(a.authSvc), authed()...)
	users.POST("/:id/kick", auth.KickUserHandler(a.users), authed()...)
	users.POST("/:id/ban", auth.BanUserHandler(a.users), authed()...)
	users.POST("/:id/unban", auth.UnbanUserHandler(a.users), authed()...)
	users.DELETE("/:id", auth.DeleteUserHandler(a.users), authed()...)

	rbacGroup := apiGroup.Group("/rbac")
	rbacGroup.GET("/roles", rbaccontrol.ListRolesHandler(rbacSvc), authed()...)
	rbacGroup.POST("/roles", rbaccontrol.CreateRoleHandler(rbacSvc), authed()...)
	rbacGroup.PATCH("/roles/:key", rbaccontrol.UpdateRoleHandler(rbacSvc), authed()...)
	rbacGroup.DELETE("/roles/:key", rbaccontrol.DeleteRoleHandler(rbacSvc), authed()...)
	rbacGroup.GET("/bindings", rbaccontrol.ListBindingsHandler(rbacSvc), authed(rbacecho.Require(authz, rbac.PermRoleManage))...)
	rbacGroup.POST("/bindings", rbaccontrol.CreateBindingHandler(rbacSvc), authed()...)
	rbacGroup.DELETE("/bindings/:id", rbaccontrol.DeleteBindingHandler(rbacSvc), authed()...)
	rbacGroup.GET("/config", rbaccontrol.GetConfigHandler(rbacSvc), authed(rbacecho.Require(authz, rbac.PermRoleManage))...)
	rbacGroup.PUT("/config", rbaccontrol.UpdateConfigHandler(rbacSvc), authed()...)
	rbacGroup.POST("/config/reset", rbaccontrol.ResetConfigHandler(rbacSvc), authed()...)

	owner := apiGroup.Group("/owner")
	owner.POST("/transfer", rbaccontrol.TransferOwnerHandler(rbacSvc), authed()...)

	admin := apiGroup.Group("/admin")
	admin.POST("/activate/local", auth.ActivateHandler(a.activate), auth.IPRateLimit(a.cfg.LoginRateLimit))
	admin.POST("/activate/zephyrpass", auth.ActivateZephyrPassHandler(a.activate), auth.IPRateLimit(a.cfg.LoginRateLimit))
	admin.GET("/metrics", a.metricsHandler(), authed(rbacecho.Require(authz, rbac.PermServerMetrics))...)
	admin.GET("/invites", auth.InviteListHandler(a.invites), authed(rbacecho.Require(authz, rbac.PermInviteManage))...)
	admin.POST("/invites", auth.InviteCreateHandler(a.invites), authed()...)
	admin.DELETE("/invites/:id", auth.InviteDeleteHandler(a.invites), authed()...)
	return nil
}

// logRoutes prints the mounted route table: one INFO summary and one DEBUG
// line per route. Echo v5 removed the v4 e.Routes() helper, so the table is
// read from the router; the full list only appears at debug level because it
// is startup diagnostics, not daily operational output.
func (a *App) logRoutes() {
	routes := a.echo.Router().Routes()
	log := a.logger.With("module", "router")
	log.Info(fmt.Sprintf("registered %d routes", len(routes)))
	for _, r := range routes {
		log.Debug("route " + r.Method + " " + r.Path)
	}
}
