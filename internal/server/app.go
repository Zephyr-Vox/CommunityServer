// Package server assembles every module into a runnable HTTP application.
package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/config"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/image"
	"zephyr.vox/server/ce/internal/moderation"
	"zephyr.vox/server/ce/internal/oss"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/relay"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/stats"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/validation"
	"zephyr.vox/server/ce/internal/zephyrpass"
)

// App is the fully assembled HTTP/WS/UDP application: database, stores,
// services, middleware, and every Protocol v2 route.
type App struct {
	cfg            *config.App
	serverID       string
	conn           *sql.DB
	stores         *store.Stores
	principals     *auth.PrincipalCache
	authSvc        *auth.AuthService
	zpClient       *zephyrpass.Client
	zpSvc          *auth.ZephyrPassService
	register       *auth.RegisterService
	users          *auth.UserService
	invites        *auth.InviteService
	activate       *auth.ActivationManager
	channels       *channel.Service
	moderation     *moderation.Service
	objects        *oss.LocalObjectStorage
	avatar         *image.AvatarService
	connections    *realtime.ConnectionCoordinator
	voice          *voiceRuntime
	relay          *relay.Relay
	load           *relay.LoadController
	metrics        *serverMetrics
	connectionAuth *auth.ConnectionAuthenticator
	upgrades       *realtime.UpgradeLimiter
	metadata       realtime.Metadata

	runtimeMu       sync.RWMutex
	stopMu          sync.Mutex
	state           *realtime.StateStore
	publication     *realtime.StatePublication
	eventBus        *realtime.EventBus
	sequencer       *realtime.PostCommitSequencer
	syncStrategy    realtime.StateSyncStrategy
	connectionState *realtime.ConnectionStatePublisher
	stats           *stats.Collector
	mutationGate    *realtime.MutationGate
	deadlines       *realtime.DeadlineScheduler
	commands        *requestAdmission
	durableCommands *realtime.DurableIdempotency

	lifecycleMu  sync.Mutex
	running      *appRun
	closing      bool
	dbCloseOnce  sync.Once
	dbCloseErr   error
	serverFP     atomic.Value
	avatarMu        sync.Mutex
	avatarClosing   bool
	avatarCtx       context.Context
	avatarCancel    context.CancelFunc
	avatarWG        sync.WaitGroup
	avatarMirrorSem chan struct{}

	fatalMu       sync.RWMutex
	realtimeFatal func(error)

	echo   *echo.Echo
	logger *slog.Logger
}

// serverErrorMapper maps infrastructure and upstream sentinel errors onto
// structured Protocol v2 503 API errors without leaking Echo or internal/api
// into transport/store/realtime packages.
func serverErrorMapper(err error) *api.Error {
	switch {
	case errors.Is(err, store.ErrCommandIdempotencyFull),
		errors.Is(err, realtime.ErrCommandQueueFull):
		return api.NewRetryableError(api.CodeOverloaded, http.StatusServiceUnavailable, "server overloaded", 2)
	case errors.Is(err, realtime.ErrSequencerClosed),
		errors.Is(err, zephyrpass.ErrRemoteUnavailable):
		return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "service unavailable", 2)
	default:
		return nil
	}
}

// New assembles the application from validated configuration: it opens the
// database, applies the embedded schema, seeds DB-backed RBAC, wires every
// service and mounts all Protocol v2 routes. Call Close when done.
func New(cfg *config.App, logger *slog.Logger) (*App, error) {
	if logger == nil {
		return nil, errors.New("server: logger must not be nil")
	}
	if err := os.MkdirAll(filepath.Dir(cfg.Server.DBPath), 0o755); err != nil {
		return nil, fmt.Errorf("server: create db dir: %w", err)
	}
	conn, err := store.Open(cfg.Server.DBPath)
	if err != nil {
		return nil, fmt.Errorf("server: open db: %w", err)
	}
	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: apply schema: %w", err)
	}

	idGen, err := snowflake.New()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: snowflake: %w", err)
	}
	now := func() int64 { return time.Now().UnixMilli() }
	stores := store.New(conn, idGen, now)
	if err := stores.SeedAndVerify(context.Background()); err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: seed installation: %w", err)
	}
	inst, err := stores.Installation.Get(context.Background())
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: load installation state: %w", err)
	}
	serverID := inst.InstallationID

	authModeStr := cfg.AuthMode
	if authModeStr == "" {
		authModeStr = config.AuthModeHybrid
	}
	authMode := auth.AuthMode(authModeStr)
	regModeStr := cfg.RegistrationMode
	if regModeStr == "" {
		regModeStr = config.RegistrationModeInviteOnly
	}
	regMode := auth.RegistrationMode(regModeStr)

	var zpClient *zephyrpass.Client
	var zpVerifier zephyrpass.TicketVerifier
	if authMode.AllowsZephyrPass() {
		if err := stores.Installation.SetOrVerifyZephyrPassIssuer(context.Background(), cfg.ZephyrPass.Issuer); err != nil {
			conn.Close()
			return nil, fmt.Errorf("server: zephyrpass issuer mismatch: %w", err)
		}
		zpClient, err = zephyrpass.NewClient(zephyrpass.ClientConfig{
			Issuer:              cfg.ZephyrPass.Issuer,
			ClientID:            cfg.ZephyrPass.ClientID,
			ClientSecret:        cfg.ZephyrPass.ClientSecret,
			JWKSRefreshInterval: cfg.ZephyrPass.JWKSRefreshInterval,
			RequestTimeout:      cfg.ZephyrPass.RequestTimeout,
		})
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("server: zephyrpass client: %w", err)
		}
		bootstrapTimeout := cfg.ZephyrPass.RequestTimeout
		if bootstrapTimeout <= 0 {
			bootstrapTimeout = 10 * time.Second
		}
		bootCtx, bootCancel := context.WithTimeout(context.Background(), bootstrapTimeout)
		bootErr := zpClient.Bootstrap(bootCtx)
		bootCancel()
		if bootErr != nil {
			conn.Close()
			return nil, fmt.Errorf("server: zephyrpass bootstrap failed: %w", bootErr)
		}
		if zpClient.Verified() {
			zpVerifier = zephyrpass.NewRemoteVerifier(zpClient)
		} else {
			zpVerifier = zephyrpass.NewLocalJWKSVerifier(zpClient, stores.ZephyrPass, time.Now)
		}
	}

	principals := auth.NewPrincipalCache(stores, time.Minute)
	principals.SetAuthMode(authMode)
	secret := []byte(cfg.JWTSecret)
	authSvc := auth.NewAuthService(stores, principals, secret, cfg.AccessTokenTTL, cfg.RefreshTokenTTL, now)
	authSvc.SetAuthMode(authMode)
	authSvc.SetIssuer(serverID)
	zpSvc := auth.NewZephyrPassService(stores, authSvc, principals, zpVerifier, authMode, regMode)
	register := auth.NewRegisterService(stores, regMode)
	register.SetAuthMode(authMode)
	objects, err := oss.NewLocalObjectStorage(cfg.Storage.BaseDir, conn, now)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: object storage: %w", err)
	}
	avatarSvc := image.NewAvatarService(stores.Users, objects, idGen, cfg.Avatar)
	users := auth.NewUserService(stores, principals, avatarSvc)
	connections := realtime.NewConnectionCoordinator()
	voice, err := newVoiceRuntime(cfg.Voice, connections, serverID, time.Now)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: voice runtime: %w", err)
	}
	authSvc.SetConnectionRevoker(connections)
	zpSvc.SetConnectionRevoker(connections)
	users.SetConnectionRevoker(connections)
	connectionAuth := auth.NewConnectionAuthenticator(secret, serverID, principals, stores.Sessions, now)
	upgrades := realtime.NewUpgradeLimiter(time.Now)
	invites := auth.NewInviteService(stores, principals, now)
	activate, err := auth.NewActivationManager(stores, secret)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: activation manager: %w", err)
	}
	activate.SetAuthMode(authMode)
	activate.SetZephyrPassVerifier(zpVerifier)
	requestSigner, err := realtime.NewRequestIdentitySigner(secret)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: durable command signer: %w", err)
	}
	durableCommands, err := realtime.NewDurableIdempotency(stores, requestSigner)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: durable command idempotency: %w", err)
	}
	registrationDurableCommands, err := realtime.NewDurableRegistrationIdempotency(stores, requestSigner)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: registration durable command idempotency: %w", err)
	}
	channels := channel.NewService(stores, principals)
	moderationSvc := moderation.NewService(stores, principals)

	voiceEndpoint, err := realtime.ValidateVoiceEndpoint(metadataHost(cfg.Server), cfg.Server.VoicePort)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: voice endpoint: %w", err)
	}

	e := echo.NewWithConfig(echo.Config{Logger: logger.With("module", "echo"), NoGroupAutoRegister404Routes: true})
	e.Validator = validation.New()
	e.HTTPErrorHandler = api.NewErrorHandler(logger, serverErrorMapper)

	metadata, err := realtime.NewMetadataFromRegistry(serverID, voice.registry)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("server: realtime metadata: %w", err)
	}
	metadata.Auth.Mode = string(authMode)
	metadata.Auth.RegistrationMode = string(regMode)
	if authMode.AllowsZephyrPass() {
		metadata.Auth.ZephyrPass = &realtime.MetadataAuthZephyrPass{
			Issuer:          cfg.ZephyrPass.Issuer,
			Audience:        serverID,
			VerifiedClient:  cfg.ZephyrPass.Verified(),
			RequireServerFP: cfg.Server.TLSMode != config.TLSModeOff,
		}
	}
	metadata.Features = []string{"voice", "temporary_channels"}

	avatarCtx, avatarCancel := context.WithCancel(context.Background())
	app := &App{
		cfg:             cfg,
		serverID:        serverID,
		conn:            conn,
		stores:          stores,
		principals:      principals,
		authSvc:         authSvc,
		zpClient:        zpClient,
		zpSvc:           zpSvc,
		register:        register,
		users:           users,
		invites:         invites,
		activate:        activate,
		channels:        channels,
		moderation:      moderationSvc,
		objects:         objects,
		avatar:          avatarSvc,
		connections:     connections,
		voice:           voice,
		metrics:         newServerMetrics(),
		connectionAuth:  connectionAuth,
		upgrades:        upgrades,
		metadata:        metadata,
		mutationGate:    realtime.NewMutationGate(),
		commands:        newRequestAdmission(),
		durableCommands: durableCommands,
		avatarCtx:       avatarCtx,
		avatarCancel:    avatarCancel,
		avatarMirrorSem: make(chan struct{}, maxConcurrentAvatarMirrors),
		echo:            e,
		logger:          logger,
	}
	zpSvc.SetServerFingerprintProvider(app.currentServerFP)
	zpSvc.SetAvatarMirror(app.scheduleAvatarMirror)
	zpSvc.SetAvatarSyncMirror(app.syncMirrorAvatar)
	activate.SetServerFingerprintProvider(app.currentServerFP)
	activate.SetAvatarMirror(app.scheduleAvatarMirror)
	app.metrics.connections = connections
	app.metrics.voice = voice
	app.voice.diagnostics = newVoiceDiagnostics()
	app.metrics.diagnostics = app.voice.diagnostics
	app.realtimeFatal = func(fatal error) {
		logger.Error("realtime sequencer failed before server run", "module", "realtime", "err", fatal)
	}
	app.deadlines = realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		var err error
		switch task.Kind {
		case "mute":
			if app.moderation != nil {
				err = app.moderation.Expire(context.Background(), task.ID, task.Generation, task.Deadline)
			}
		case "temporary":
			if app.channels != nil {
				err = app.channels.ExpireTemporary(context.Background(), task.ID, task.Generation, task.Deadline)
			}
		}
		if err != nil {
			if errors.Is(err, realtime.ErrCommandQueueFull) {
				app.deadlines.ScheduleAfter(task, 50*time.Millisecond)
				return
			}
			if errors.Is(err, realtime.ErrSequencerClosed) || errors.Is(err, context.Canceled) {
				return
			}
			app.reportRealtimeFatal(fmt.Errorf("deadline callback: %w", err))
		}
	})
	if err := app.startRealtime(context.Background()); err != nil {
		conn.Close()
		return nil, err
	}
	accountRuntime, err := auth.NewStateMutationRuntime(stores, principals, app.state, app.sequencer, app.mutationGate)
	if err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: account mutation runtime: %w", err)
	}
	register.SetStateMutationGate(app.mutationGate)
	register.SetStateCommandRuntime(accountRuntime)
	accountRuntime.SetVoiceRelayCoordinator(connections)
	accountRuntime.SetDurableIdempotency(durableCommands)
	accountRuntime.SetRegistrationDurableIdempotency(registrationDurableCommands)
	activate.SetStateMutationGate(app.mutationGate)
	activate.SetStateCommandRuntime(accountRuntime)
	users.SetStateMutationGate(app.mutationGate)
	users.SetStateCommandRuntime(accountRuntime)
	invites.SetStateCommandRuntime(accountRuntime)
	authSvc.SetStateMutationGate(app.mutationGate)
	authSvc.SetStateCommandRuntime(accountRuntime)
	zpSvc.SetStateMutationGate(app.mutationGate)
	zpSvc.SetStateCommandRuntime(accountRuntime)
	avatarSvc.SetStateMutationGate(app.mutationGate)
	avatarSvc.SetStateMutationPreparer(accountRuntime.PrepareHTTPMutation)
	avatarSvc.SetStateMutationExecutor(func(ctx context.Context, userID int64, mutate image.StateMutationFunc) (any, error) {
		return accountRuntime.Run(ctx, []int64{userID}, func(commandCtx context.Context, txStores *store.Stores) (auth.AccountMutationResult, error) {
			value, err := mutate(commandCtx, txStores)
			if err != nil {
				return auth.AccountMutationResult{}, err
			}
			return auth.AccountMutationResult{
				Value:  value,
				Change: auth.StateChange{EventType: "user.updated", UserID: userID},
			}, nil
		})
	})
	channels.SetStateMutationGate(app.mutationGate)
	channels.SetDurableIdempotency(durableCommands)
	channels.SetStateCommandRuntime(app.state, app.sequencer)
	channels.SetDeadlineScheduler(app.deadlines)
	channels.SetVoiceRuntime(voice.Manager(), connections, voiceEndpoint, cfg.Server.TLSMode != config.TLSModeOff)
	app.connectionState.SetVoiceAuthorityProjection(channels.VoiceAuthorityProjection())
	moderationSvc.SetStateMutationGate(app.mutationGate)
	moderationSvc.SetVoiceRelayCoordinator(connections)
	moderationSvc.SetDurableIdempotency(durableCommands)
	moderationSvc.SetStateCommandRuntime(app.state, app.sequencer)
	moderationSvc.SetDeadlineScheduler(app.deadlines)
	if err := moderationSvc.RestoreExpiries(context.Background()); err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: restore moderation expiries: %w", err)
	}
	if err := channels.RestoreTemporarySchedules(context.Background()); err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: restore temporary channel schedules: %w", err)
	}
	loadController, err := relay.NewLoadController(relay.HardLimits{
		GlobalPacketsPerSec:  voice.globalPacketsPerSec,
		SessionPacketsPerSec: voice.sessionPacketsPerSec,
	}, time.Now)
	if err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: load controller: %w", err)
	}
	app.load = loadController
	app.metrics.load = loadController
	app.voice.load = loadController
	loadController.SetUpdateFunc(func(limits relay.SoftLimits) {
		if app.relay != nil {
			app.relay.SetSoftLimits(limits)
		}
	})
	mediaRelay, err := newApplicationRelay(app)
	if err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: relay: %w", err)
	}
	app.relay = mediaRelay
	app.metrics.relay = mediaRelay
	app.voice.relay = mediaRelay
	app.metrics.publication = app.publication
	if strategy, ok := app.syncStrategy.(*realtime.FullSnapshotSyncStrategy); ok {
		app.metrics.syncStrategy = strategy
	}
	if err := voice.server.SetFrameHandler(mediaRelay.Handle); err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: relay frame handler: %w", err)
	}
	if err := voice.server.SetStatsHandler(app.metrics.observeProtocol); err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: voice metrics handler: %w", err)
	}
	voice.loadInput = app.metrics.loadInput
	if err := app.routes(e); err != nil {
		_ = app.stopRealtime(context.Background())
		conn.Close()
		return nil, fmt.Errorf("server: mount routes: %w", err)
	}
	app.logRoutes()
	return app, nil
}

// ServerID returns the community server's unique identifier (its persisted
// installation_id).
func (a *App) ServerID() string {
	if a == nil {
		return ""
	}
	return a.serverID
}

// Echo returns the assembled HTTP handler, used by tests and by the cmd
// entry point to serve requests.
func (a *App) Echo() *echo.Echo {
	return a.echo
}

// Close prevents a later Run, stops active WebSocket admission and the
// realtime worker, and finally releases the SQLite connection. It is safe to
// call concurrently and is idempotent.
func (a *App) Close() error {
	if a == nil {
		return nil
	}
	a.lifecycleMu.Lock()
	a.closing = true
	running := a.running
	a.lifecycleMu.Unlock()
	if running != nil {
		running.supervisor.BeginShutdown()
		<-running.done
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	a.stopAvatarMirrors()
	if a.zpClient != nil {
		a.zpClient.CloseIdleConnections()
	}
	connectionsErr := a.ShutdownConnections(ctx)
	realtimeErr := a.stopRealtime(ctx)
	if connectionsErr != nil || realtimeErr != nil {
		return errors.Join(connectionsErr, realtimeErr)
	}
	return a.closeDatabase()
}

// stopAvatarMirrors blocks new avatar mirror work, cancels any in-flight inline
// or background mirror requests, and waits for active mirror goroutines to exit.
func (a *App) stopAvatarMirrors() {
	if a == nil {
		return
	}
	a.avatarMu.Lock()
	a.avatarClosing = true
	avatarCancel := a.avatarCancel
	a.avatarMu.Unlock()
	if avatarCancel != nil {
		avatarCancel()
	}
	a.avatarWG.Wait()
}

// EnsureActivationCode makes sure a first-owner activation code exists.
func (a *App) EnsureActivationCode(ctx context.Context) (code string, ok bool, err error) {
	return a.activate.EnsureCode(ctx)
}
