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

// routes mounts every Protocol v2 endpoint on e (/healthz and /api/v2/*).
// Gateway/account-scoped endpoints live directly under /api/v2; server-scoped
// endpoints live under /api/v2/servers/:server_id and validate :server_id
// against the community installation_id.
func (a *App) routes(e *echo.Echo) error {
	e.Use(requestIDMiddleware())
	e.Use(a.commandAdmissionMiddleware())
	e.Use(a.requestLogging())

	publicMedia, err := a.objects.GetHandler(image.AvatarBucket)
	if err != nil {
		return err
	}

	jwtSecret := []byte(a.cfg.JWTSecret)
	serverID := a.serverID
	jwtMW := echojwt.WithConfig(echojwt.Config{
		ParseTokenFunc: func(_ *echo.Context, tokenString string) (any, error) {
			claims, err := auth.ParseAccess(jwtSecret, serverID, tokenString)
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
	authnMW := rbacecho.AuthN(auth.NewPrincipalResolver(a.principals, serverID))
	serverIDMW := requireServerID(serverID)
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

	// authed wraps the standard authentication chain for gateway routes.
	authed := func(extra ...echo.MiddlewareFunc) []echo.MiddlewareFunc {
		return append([]echo.MiddlewareFunc{jwtMW, authnMW}, extra...)
	}
	// serverAuthed authenticates first and then validates :server_id before any
	// permission middleware or handler runs.
	serverAuthed := func(extra ...echo.MiddlewareFunc) []echo.MiddlewareFunc {
		return append([]echo.MiddlewareFunc{jwtMW, authnMW, serverIDMW}, extra...)
	}

	e.GET("/healthz", func(c *echo.Context) error {
		return api.OK(c, http.StatusOK, healthResponse{
			Status:  "ok",
			Version: a.metadata.Gateway.Version,
		})
	})

	apiGroup := e.Group("/api/v2")
	apiGroup.GET("/media/:file", publicMedia)
	apiGroup.GET("/metadata", realtime.MetadataHandlerWithProvider(func(ctx context.Context) (realtime.Metadata, error) {
		meta := a.metadata
		inst, err := a.stores.Installation.Get(ctx)
		if err != nil {
			return realtime.Metadata{}, err
		}
		meta.Auth.ActivationRequired = inst.Initialized == 0
		meta.DefaultServer = &realtime.MetadataServer{
			ID:       inst.InstallationID,
			Name:     inst.Name,
			Icon:     nullStringPtr(inst.Icon),
			IconHash: nullStringPtr(inst.IconHash),
		}
		return meta, nil
	}))
	apiGroup.GET("/ws", realtime.WebSocketHandlerWithOptions(
		a.connectionAuthenticator(),
		a.connections,
		a.upgradeLimiter(),
		a.currentStateSync,
		a.connectionStatePublisher(),
		a.channels,
		realtime.WebSocketOptions{AllowedOrigins: a.cfg.Server.WSAllowedOrigins},
	))
	apiGroup.GET("/servers", auth.ServersHandler(a.currentServerProfile, a.users), authed()...)

	// Gateway auth endpoints.
	authGroup := apiGroup.Group("/auth")
	authGroup.POST("/local/register", auth.RegisterHandler(a.register, a.authSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/local/login", auth.LoginHandler(a.authSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/zephyrpass/login", auth.ZephyrPassLoginHandler(a.zpSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	authGroup.POST("/refresh", auth.RefreshHandler(a.authSvc))
	authGroup.POST("/logout", auth.LogoutHandler(a.authSvc))

	// Gateway self-service account endpoints.
	me := apiGroup.Group("/me")
	me.GET("", auth.MeHandler(a.stores.Users), authed()...)
	me.PATCH("", auth.MeProfileHandler(a.users), authed()...)
	me.POST("/avatar", image.UploadAvatarHandler(a.avatar), authed()...)
	me.DELETE("/avatar", image.DeleteAvatarHandler(a.avatar), authed()...)
	me.POST("/password", auth.MePasswordHandler(a.authSvc), authed()...)
	me.POST("/profile/sync", auth.SyncProfileHandler(a.zpSvc), authed()...)

	// Gateway admin endpoints (bootstrap activation & process metrics).
	admin := apiGroup.Group("/admin")
	admin.POST("/activate/local", auth.ActivateHandler(a.activate, a.authSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	admin.POST("/activate/zephyrpass", auth.ActivateZephyrPassHandler(a.activate, a.authSvc), auth.IPRateLimit(a.cfg.LoginRateLimit))
	admin.GET("/metrics", a.metricsHandler(), authed(rbacecho.Require(authz, rbac.PermServerMetrics))...)

	// Server-scoped (tenant-addressed) endpoints.
	profileSvc := newServerProfileService(serverID, a.stores, a.principals, state, sequencer, a.mutationGate, a.durableCommands, a.avatar)
	srv := apiGroup.Group("/servers/:server_id")
	srv.GET("", profileSvc.getHandler(), serverAuthed()...)
	srv.PATCH("", profileSvc.updateHandler(), serverAuthed()...)
	srv.POST("/icon", profileSvc.uploadIconHandler(), serverAuthed()...)
	srv.DELETE("/icon", profileSvc.deleteIconHandler(), serverAuthed()...)
	srv.GET("/snapshot", realtime.SnapshotHandler(a.currentStateSync), serverAuthed()...)
	srv.GET("/me", realtime.MemberSelfHandler(a.currentStateSync), serverAuthed()...)

	srv.GET("/groups", channel.ListGroupsHandler(a.channels), serverAuthed()...)
	srv.POST("/groups", channel.CreateGroupHandler(a.channels), serverAuthed()...)
	srv.GET("/groups/:id/access", channel.ListGroupAccessHandler(a.channels), serverAuthed()...)
	srv.POST("/groups/:id/access", channel.AddGroupAccessHandler(a.channels), serverAuthed()...)
	srv.DELETE("/groups/:id/access/:access_id", channel.DeleteGroupAccessHandler(a.channels), serverAuthed()...)
	srv.GET("/groups/:id", channel.GetGroupHandler(a.channels), serverAuthed()...)
	srv.PATCH("/groups/:id", channel.UpdateGroupHandler(a.channels), serverAuthed()...)
	srv.DELETE("/groups/:id", channel.DeleteGroupHandler(a.channels), serverAuthed()...)

	srv.GET("/channels", channel.ListChannelsHandler(a.channels), serverAuthed()...)
	srv.POST("/channels", channel.CreateChannelHandler(a.channels), serverAuthed()...)
	srv.GET("/channels/:id/access", channel.ListChannelAccessHandler(a.channels), serverAuthed()...)
	srv.POST("/channels/:id/access", channel.AddChannelAccessHandler(a.channels), serverAuthed()...)
	srv.DELETE("/channels/:id/access/:access_id", channel.DeleteChannelAccessHandler(a.channels), serverAuthed()...)
	srv.GET("/channels/:id", channel.GetChannelHandler(a.channels), serverAuthed()...)
	srv.PATCH("/channels/:id", channel.UpdateChannelHandler(a.channels), serverAuthed()...)
	srv.DELETE("/channels/:id", channel.DeleteChannelHandler(a.channels), serverAuthed()...)
	srv.POST("/channels/:id/members/:user_id/kick", channel.KickVoiceMemberHandler(a.channels), serverAuthed()...)

	srv.GET("/mutes", moderation.ListHandler(a.moderation), serverAuthed()...)
	srv.POST("/mutes", moderation.CreateHandler(a.moderation), serverAuthed()...)
	srv.PATCH("/mutes/:id", moderation.UpdateHandler(a.moderation), serverAuthed()...)
	srv.DELETE("/mutes/:id", moderation.DeleteHandler(a.moderation), serverAuthed()...)

	users := srv.Group("/users")
	users.GET("", auth.ListUsersHandler(a.users), serverAuthed(rbacecho.Require(authz, rbac.PermUserRead))...)
	users.GET("/:id", auth.GetUserHandler(a.users), serverAuthed(rbacecho.Require(authz, rbac.PermUserRead))...)
	users.PATCH("/:id", auth.UpdateUserHandler(a.users), serverAuthed()...)
	users.POST("/:id/password", auth.ResetUserPasswordHandler(a.authSvc), serverAuthed()...)
	users.POST("/:id/ban", auth.BanUserHandler(a.users), serverAuthed()...)
	users.POST("/:id/unban", auth.UnbanUserHandler(a.users), serverAuthed()...)
	users.DELETE("/:id", auth.DeleteUserHandler(a.users), serverAuthed()...)

	rbacGroup := srv.Group("/rbac")
	rbacGroup.GET("/roles", rbaccontrol.ListRolesHandler(rbacSvc), serverAuthed()...)
	rbacGroup.POST("/roles", rbaccontrol.CreateRoleHandler(rbacSvc), serverAuthed()...)
	rbacGroup.PATCH("/roles/:key", rbaccontrol.UpdateRoleHandler(rbacSvc), serverAuthed()...)
	rbacGroup.DELETE("/roles/:key", rbaccontrol.DeleteRoleHandler(rbacSvc), serverAuthed()...)
	rbacGroup.GET("/bindings", rbaccontrol.ListBindingsHandler(rbacSvc), serverAuthed(rbacecho.Require(authz, rbac.PermRoleManage))...)
	rbacGroup.POST("/bindings", rbaccontrol.CreateBindingHandler(rbacSvc), serverAuthed()...)
	rbacGroup.DELETE("/bindings/:id", rbaccontrol.DeleteBindingHandler(rbacSvc), serverAuthed()...)
	rbacGroup.GET("/config", rbaccontrol.GetConfigHandler(rbacSvc), serverAuthed(rbacecho.Require(authz, rbac.PermRoleManage))...)
	rbacGroup.PUT("/config", rbaccontrol.UpdateConfigHandler(rbacSvc), serverAuthed()...)
	rbacGroup.POST("/config/reset", rbaccontrol.ResetConfigHandler(rbacSvc), serverAuthed()...)

	srv.POST("/owner/transfer", rbaccontrol.TransferOwnerHandler(rbacSvc), serverAuthed()...)

	invites := srv.Group("/invites")
	invites.GET("", auth.InviteListHandler(a.invites), serverAuthed(rbacecho.Require(authz, rbac.PermInviteManage))...)
	invites.POST("", auth.InviteCreateHandler(a.invites), serverAuthed()...)
	invites.DELETE("/:id", auth.InviteDeleteHandler(a.invites), serverAuthed()...)

	return nil
}

// logRoutes prints the mounted route table: one INFO summary and one DEBUG
// line per route.
func (a *App) logRoutes() {
	routes := a.echo.Router().Routes()
	log := a.logger.With("module", "router")
	log.Info(fmt.Sprintf("registered %d routes", len(routes)))
	for _, r := range routes {
		log.Debug("route " + r.Method + " " + r.Path)
	}
}
