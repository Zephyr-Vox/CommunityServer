package realtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
)

const (
	// MaxInboundWebSocketMessage is the fixed v1 message-size limit. It is set
	// on the underlying WebSocket before the read loop begins.
	MaxInboundWebSocketMessage = 64 << 10
	// MaxWebSocketStateItems and MaxWebSocketStateBytes bound regular
	// state/control delivery. Response and terminal lanes are reserved outside
	// this budget so a slow state consumer cannot strand a command ACK or close.
	MaxWebSocketStateItems = 256
	MaxWebSocketStateBytes = 1 << 20
	// MaxWebSocketTelemetryBytes bounds the one latest-only voice.stats frame
	// kept for a connection. Telemetry never consumes replay/control capacity.
	MaxWebSocketTelemetryBytes = 16 << 10

	websocketHelloTimeout    = 10 * time.Second
	websocketResyncTimeout   = 15 * time.Second
	websocketMaxResyncRounds = 3
	websocketPingInterval    = 20 * time.Second
	websocketLivenessWindow  = 60 * time.Second
	websocketWriteDeadline   = 10 * time.Second
	websocketCommandTimeout  = 10 * time.Second
	websocketCommandRate     = 20.0
	websocketCommandBurst    = 40.0

	// MaxWebSocketResponseItems and MaxWebSocketResponseBytes reserve delivery
	// capacity for result-bearing command ACKs independently of the ordinary
	// state/control queue.
	MaxWebSocketResponseItems = 16
	MaxWebSocketResponseBytes = 64 << 10
	MaxWebSocketTerminalItems = 2
	MaxWebSocketTerminalBytes = 8 << 10

	websocketMalformedCommandLimit = 3
	websocketRateLimitCloseLimit   = 3

	websocketCloseProtocol   = 4000
	websocketCloseExpired    = 4001
	websocketCloseRevoked    = 4002
	websocketCloseAbuse      = 4003
	websocketCloseSync       = 4004
	websocketCloseShutdown   = 4005
	websocketCloseSlow       = 4006
	websocketCloseOverloaded = 4007
	websocketCloseLiveness   = 4008
)

var (
	// ErrWSAccountBanned signals a banned account during WS handshake or lease update.
	ErrWSAccountBanned = errors.New("realtime: ws account banned")
	// ErrWSTokenExpired signals an expired access token during WS handshake or lease update.
	ErrWSTokenExpired = errors.New("realtime: ws token expired")
	// ErrWSAuthRevoked signals a revoked login session or auth_version mismatch.
	ErrWSAuthRevoked = errors.New("realtime: ws auth revoked")
	// ErrWSUnauthorized signals an invalid or mismatched access token.
	ErrWSUnauthorized = errors.New("realtime: ws unauthorized")
	// ErrWSTransient signals a temporary server/database error during auth.update
	// that must return retryable command.error without killing the connection.
	ErrWSTransient = errors.New("realtime: ws transient error")
)

const maxWebSocketResponseFrameBytes = MaxWebSocketResponseBytes / MaxWebSocketResponseItems

var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

type syncPhase uint8

const (
	syncPhaseInitial syncPhase = iota + 1
	syncPhaseSyncing
	syncPhaseResyncRequired
	syncPhaseLive
)

// WebSocketIdentity is the authenticated identity retained by one WebSocket
// control connection.
type WebSocketIdentity struct {
	UserID          int64
	LoginSessionID  int64
	DeviceID        string
	AccessExpiresAt int64
}

// WebSocketAuthenticator verifies an access token and runs its callback while
// the corresponding principal mutation barrier is held.
type WebSocketAuthenticator interface {
	Authenticate(context.Context, string, func(WebSocketIdentity) error) (WebSocketIdentity, error)
	UpdateLease(context.Context, string, int64, int64, func(WebSocketIdentity) error) (WebSocketIdentity, error)
}

// WSCommandError carries a Protocol v1 structured error for WS command.error.
type WSCommandError struct {
	Code      string
	Message   string
	Retryable bool
	Data      any
}

// Error implements the error interface.
func (e *WSCommandError) Error() string {
	if e == nil {
		return ""
	}
	return e.Code + ": " + e.Message
}

// VoiceJoinRequest is the validated payload of a WS voice.join command.
type VoiceJoinRequest struct {
	ChannelID              int64
	ExpectedVoiceSessionID string
	ForceNew               bool
	SelfMuted              *bool
	SelfDeafened           *bool
}

// VoiceJoinReply is the command.ok payload of a WS voice.join command.
type VoiceJoinReply struct {
	Action         string `json:"action"`
	VoiceSessionID string `json:"voice_session_id"`
	ChannelID      string `json:"channel_id"`
	Encrypted      bool   `json:"encrypted"`
	Key            string `json:"key,omitempty"`
	MaxPayload     int    `json:"max_payload"`
	ExpiresAt      int64  `json:"expires_at"`
	Warning        string `json:"warning,omitempty"`
}

// VoiceAttachRequest is the validated payload of a WS voice.attach command.
type VoiceAttachRequest struct {
	VoiceSessionID string
}

// VoiceAttachReply is the command.ok payload of a WS voice.attach command.
type VoiceAttachReply struct {
	VoiceSessionID string `json:"voice_session_id"`
	ChannelID      string `json:"channel_id"`
	ExpiresAt      int64  `json:"expires_at"`
}

// VoiceLeaveRequest is the validated payload of a WS voice.leave command.
type VoiceLeaveRequest struct {
	VoiceSessionID string
}

// VoiceStateSetRequest is the validated payload of a WS voice.state.set command.
type VoiceStateSetRequest struct {
	SelfMuted    bool
	SelfDeafened bool
}

// VoiceStateSetReply is the command.ok payload of a WS voice.state.set command.
type VoiceStateSetReply struct {
	SelfMuted    bool `json:"self_muted"`
	SelfDeafened bool `json:"self_deafened"`
}

// VoiceCommandHandler executes WebSocket voice signaling commands for a live
// control connection.
type VoiceCommandHandler interface {
	JoinVoiceWS(ctx context.Context, ref ControlConnectionRef, sourceIP string, req VoiceJoinRequest) (VoiceJoinReply, error)
	AttachVoiceWS(ctx context.Context, ref ControlConnectionRef, req VoiceAttachRequest) (VoiceAttachReply, error)
	LeaveVoiceWS(ctx context.Context, ref ControlConnectionRef, req VoiceLeaveRequest) error
	SetVoiceStateWS(ctx context.Context, ref ControlConnectionRef, req VoiceStateSetRequest) (VoiceStateSetReply, error)
}

// WebSocketHandler mounts GET /api/v1/ws without voice command support (for
// focused realtime transport tests).
func WebSocketHandler(authenticator WebSocketAuthenticator, coordinator *ConnectionCoordinator, upgrades *UpgradeLimiter, syncStrategy func() StateSyncStrategy, lifecycle ControlConnectionPublisher) echo.HandlerFunc {
	return WebSocketHandlerWithVoice(authenticator, coordinator, upgrades, syncStrategy, lifecycle, nil)
}

// WebSocketHandlerWithVoice is the full Protocol v1 GET /api/v1/ws adapter.
// It supports ?replaces=<old_control_connection_id>, zero-lock upgrades,
// monotonic sync_id with Live in-place resync, cold-start initial_presence,
// 60s RFC 6455 Ping/Pong liveness, and WS voice.join/voice.attach/voice.leave.
func WebSocketHandlerWithVoice(authenticator WebSocketAuthenticator, coordinator *ConnectionCoordinator, upgrades *UpgradeLimiter, syncStrategy func() StateSyncStrategy, lifecycle ControlConnectionPublisher, voice VoiceCommandHandler) echo.HandlerFunc {
	return func(c *echo.Context) error {
		if authenticator == nil || coordinator == nil || upgrades == nil || syncStrategy == nil || lifecycle == nil {
			return api.NewError(api.CodeInternal, http.StatusInternalServerError, "WebSocket handler is not initialized")
		}
		strategy := syncStrategy()
		if strategy == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		if !coordinator.AdmissionOpen() {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server shutting down", 2)
		}
		sourceIP, ok := requestSourceIP(c.Request())
		if !ok {
			return api.NewError(api.CodeMalformedRequest, http.StatusBadRequest, "invalid remote address")
		}
		if !upgrades.Allow(sourceIP) {
			return api.NewRetryableError(api.CodeRateLimited, http.StatusTooManyRequests, "websocket upgrade rate limited", 2)
		}
		var replacesID [16]byte
		if rawReplaces := c.QueryParam("replaces"); rawReplaces != "" {
			parsed, ok := parseHex16(rawReplaces)
			if !ok {
				return api.InvalidField("replaces", "must be 32 lowercase hexadecimal characters")
			}
			replacesID = parsed
		}
		accessToken, ok := bearerAccessToken(c.Request().Header.Get(echo.HeaderAuthorization))
		if !ok {
			return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
		}

		var reservation *ConnectionReservation
		identity, err := authenticator.Authenticate(c.Request().Context(), accessToken, func(identity WebSocketIdentity) error {
			var reserveErr error
			reservation, reserveErr = coordinator.ReserveConnectWithOptions(identity.UserID, identity.LoginSessionID, identity.DeviceID, sourceIP, replacesID)
			return reserveErr
		})
		if err != nil {
			return webSocketAuthenticationError(err)
		}
		if reservation == nil {
			return api.NewError(api.CodeInternal, http.StatusInternalServerError, "authentication completed without a connection reservation")
		}

		conn, err := (&websocket.Upgrader{}).Upgrade(c.Response(), c.Request(), nil)
		if err != nil {
			reservation.Abort()
			return nil
		}
		pump := newWebSocketWritePump(conn)
		ref, lease, err := lifecycle.Activate(c.Request().Context(), reservation, pump, identity.AccessExpiresAt)
		if err != nil {
			resRef := reservation.Ref()
			closeCode := websocketCloseOverloaded
			closeReason := "server overloaded"
			if errors.Is(err, ErrConnectionNotOpening) {
				closeCode = websocketCloseRevoked
				closeReason = "connection revoked"
			}
			pump.RequestClose(closeCode, closeReason)
			<-pump.Done()
			reservation.Abort()
			if state, ok := coordinator.State(resRef); ok {
				if state == ConnectionActive {
					coordinator.BeginDisconnect(resRef, closeCode, closeReason)
				}
				coordinator.FinishDisconnect(resRef)
			}
			return nil
		}

		syncDeadline := newSyncDeadline(coordinator, ref)
		syncState := &wsSyncState{phase: syncPhaseInitial}
		syncConnection := &webSocketSyncConnection{
			ref:          ref,
			pump:         pump,
			coordinator:  coordinator,
			syncState:    syncState,
			syncDeadline: syncDeadline,
		}

		var peerNormalClose atomic.Bool
		conn.SetReadLimit(MaxInboundWebSocketMessage)
		if err := conn.SetReadDeadline(time.Now().Add(websocketLivenessWindow)); err != nil {
			coordinator.BeginDisconnect(ref, websocketCloseProtocol, "read deadline failure")
			<-pump.Done()
			coordinator.FinishDisconnect(ref)
			return nil
		}
		conn.SetPongHandler(func(string) error {
			return conn.SetReadDeadline(time.Now().Add(websocketLivenessWindow))
		})
		conn.SetPingHandler(func(data string) error {
			// Protocol v1 §4.2: any valid inbound Ping also refreshes the 60s
			// liveness window so client-initiated active probes keep the link alive.
			if err := conn.SetReadDeadline(time.Now().Add(websocketLivenessWindow)); err != nil {
				return err
			}
			pump.RequestPong([]byte(data))
			return nil
		})
		conn.SetCloseHandler(func(code int, _ string) error {
			if code == websocket.CloseNormalClosure {
				peerNormalClose.Store(true)
			}
			return nil
		})

		if !pump.Enqueue(webSocketReadyFrame(ref, identity.AccessExpiresAt, time.Now().UnixMilli())) {
			coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
			<-pump.Done()
			coordinator.FinishDisconnect(ref)
			return nil
		}

		syncDeadline.Schedule(websocketHelloTimeout)
		leaseTimer := newAuthLeaseTimer(coordinator, ref)
		leaseTimer.Schedule(lease)
		stopPing := make(chan struct{})
		go runWebSocketPings(pump, stopPing)

		defer func() {
			close(stopPing)
			syncDeadline.Stop()
			leaseTimer.Stop()
			strategy.OnDisconnect(ref)
			if peerNormalClose.Load() {
				coordinator.BeginDisconnect(ref, int(websocket.CloseNormalClosure), "normal_closure")
			} else {
				coordinator.BeginDisconnect(ref, websocketCloseLiveness, "eof")
			}
			<-pump.Done()
			coordinator.FinishDisconnect(ref)
		}()

		commands := newWebSocketCommandLimiter(time.Now)
		requestIDs := newWebSocketRequestTracker()
		malformedCommands := 0
		rateLimitViolations := 0
		sourceIPText := sourceIP.String()
		for {
			messageType, payload, readErr := conn.ReadMessage()
			if readErr != nil {
				if closeErr, ok := errors.AsType[*websocket.CloseError](readErr); ok && closeErr.Code == websocket.CloseNormalClosure {
					peerNormalClose.Store(true)
				} else if networkErr, ok := errors.AsType[net.Error](readErr); ok && networkErr.Timeout() {
					coordinator.BeginDisconnect(ref, websocketCloseLiveness, "liveness_timeout")
				}
				return nil
			}
			if messageType != websocket.TextMessage {
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
				return nil
			}
			if lease, ok := coordinator.AuthLease(ref); !ok || coordinator.ExpireAuthLease(ref, lease, time.Now().UnixMilli()) {
				return nil
			}

			var envelope webSocketClientEnvelope
			if err := json.Unmarshal(payload, &envelope); err != nil || envelope.Type == "" {
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
				return nil
			}
			if err := conn.SetReadDeadline(time.Now().Add(websocketLivenessWindow)); err != nil {
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "read deadline failure")
				return nil
			}

			switch envelope.Type {
			case "sync.hello":
				hello, ok := parseSyncHelloData(envelope.Data)
				if !ok || hello.SyncID == 0 {
					coordinator.BeginDisconnect(ref, websocketCloseProtocol, "invalid sync.hello")
					return nil
				}
				if hello.InitialPresence != nil && !validClientPresence(hello.InitialPresence.Status, hello.InitialPresence.Activity) {
					coordinator.BeginDisconnect(ref, websocketCloseProtocol, "invalid initial_presence")
					return nil
				}
				if !commands.Allow() {
					coordinator.BeginDisconnect(ref, websocketCloseAbuse, "command rate limited")
					return nil
				}
				syncState.mu.Lock()
				if hello.SyncID <= syncState.currentSyncID {
					syncState.mu.Unlock()
					coordinator.BeginDisconnect(ref, websocketCloseProtocol, "non-monotonic sync_id")
					return nil
				}
				syncState.currentSyncID = hello.SyncID
				syncState.phase = syncPhaseSyncing
				syncState.mu.Unlock()

				result, err := strategy.OnHello(syncConnection, hello.SyncID, hello.Cursor)
				if err != nil {
					if errors.Is(err, ErrEventConsumerSlow) || errors.Is(err, ErrSyncAttemptClosed) {
						return nil
					}
					coordinator.BeginDisconnect(ref, websocketCloseProtocol, "state sync failure")
					return nil
				}
				if result.RequiredReason != "" {
					syncState.mu.Lock()
					syncState.resyncRounds++
					rounds := syncState.resyncRounds
					if rounds > websocketMaxResyncRounds {
						syncState.mu.Unlock()
						coordinator.BeginDisconnect(ref, websocketCloseSync, "max resync rounds exceeded")
						return nil
					}
					syncState.phase = syncPhaseResyncRequired
					syncDeadline.Schedule(websocketResyncTimeout)
					enqueued := pump.Enqueue(webSocketSyncRequiredFrame(hello.SyncID, result.RequiredReason, 0))
					syncState.mu.Unlock()
					if !enqueued {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				syncState.mu.Lock()
				alreadyResynced := syncState.resyncTriggeredForSyncID == hello.SyncID
				if !alreadyResynced {
					syncState.phase = syncPhaseLive
					syncState.resyncRounds = 0
					syncDeadline.Stop()
				}
				syncState.mu.Unlock()
				if !alreadyResynced {
					lifecycle.OnSyncLive(ref, hello.InitialPresence)
				}

			case "auth.update":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				accessToken, ok := authUpdateToken(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeMalformedRequest, "malformed request", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				var renewed AuthLease
				updated, err := authenticator.UpdateLease(commandCtx, accessToken, ref.UserID, ref.LoginSessionID, func(identity WebSocketIdentity) error {
					var renewErr error
					renewed, renewErr = coordinator.RenewAuthLease(ref, identity.AccessExpiresAt, time.Now().UnixMilli())
					return renewErr
				})
				cancel()
				if err != nil {
					if errors.Is(err, ErrWSTransient) || errors.Is(err, context.DeadlineExceeded) {
						if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeUnavailable, "temporary authentication error", true, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
							return nil
						}
						continue
					}
					response.release()
					if errors.Is(err, ErrWSAccountBanned) || errors.Is(err, ErrWSAuthRevoked) {
						coordinator.BeginDisconnect(ref, websocketCloseRevoked, "auth revoked")
					} else {
						coordinator.BeginDisconnect(ref, websocketCloseExpired, "unauthorized")
					}
					return nil
				}
				leaseTimer.Schedule(renewed)
				if !pump.EnqueueResponse(response, webSocketAuthUpdatedFrame(envelope.RequestID, updated.AccessExpiresAt, time.Now().UnixMilli())) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			case "presence.set":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				if !syncState.isLive() {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeSyncIncomplete, "sync incomplete", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				status, activity, ok := presenceSetData(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeMalformedRequest, "malformed request", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				result, err := lifecycle.SetPresence(commandCtx, ref, status, activity)
				cancel()
				if err != nil {
					switch {
					case errors.Is(err, ErrPresenceRateLimited):
						if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeRateLimited, "rate limited", true, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
							return nil
						}
					case errors.Is(err, ErrInvalidPresence):
						malformedCommands++
						if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInvalidParameters, "invalid presence", false, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
							return nil
						}
						if malformedCommands >= websocketMalformedCommandLimit {
							coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
							return nil
						}
					case errors.Is(err, ErrCommandQueueFull), errors.Is(err, context.DeadlineExceeded):
						if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeOverloaded, "server overloaded", true, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
							return nil
						}
					case errors.Is(err, ErrConnectionNotActive), errors.Is(err, ErrConnectionUnauthorized):
						response.release()
						coordinator.BeginDisconnect(ref, websocketCloseExpired, "unauthorized")
						return nil
					default:
						if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInternal, "presence update failed", true, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
							return nil
						}
					}
					continue
				}
				if !pump.EnqueueResponse(response, webSocketPresenceUpdatedFrame(envelope.RequestID, result.CommandID)) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			case "voice.join":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				if !syncState.isLive() {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeSyncIncomplete, "sync incomplete", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				if voice == nil {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeUnavailable, "voice unavailable", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				req, ok := parseVoiceJoinData(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInvalidParameters, "invalid voice.join payload", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				reply, err := voice.JoinVoiceWS(commandCtx, ref, sourceIPText, req)
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, envelope.RequestID, envelope.Type, err) {
						return nil
					}
					continue
				}
				if !pump.EnqueueResponse(response, webSocketVoiceJoinFrame(envelope.RequestID, reply)) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			case "voice.attach":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				if !syncState.isLive() {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeSyncIncomplete, "sync incomplete", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				if voice == nil {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeUnavailable, "voice unavailable", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				req, ok := parseVoiceSessionOnlyData(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInvalidParameters, "invalid voice.attach payload", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				reply, err := voice.AttachVoiceWS(commandCtx, ref, VoiceAttachRequest{VoiceSessionID: req})
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, envelope.RequestID, envelope.Type, err) {
						return nil
					}
					continue
				}
				if !pump.EnqueueResponse(response, webSocketVoiceAttachFrame(envelope.RequestID, reply)) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			case "voice.leave":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				if !syncState.isLive() {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeSyncIncomplete, "sync incomplete", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				if voice == nil {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeUnavailable, "voice unavailable", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				req, ok := parseVoiceSessionOnlyData(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInvalidParameters, "invalid voice.leave payload", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				err := voice.LeaveVoiceWS(commandCtx, ref, VoiceLeaveRequest{VoiceSessionID: req})
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, envelope.RequestID, envelope.Type, err) {
						return nil
					}
					continue
				}
				if !pump.EnqueueResponse(response, webSocketVoiceLeaveFrame(envelope.RequestID)) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			case "voice.state.set":
				response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, envelope, &rateLimitViolations)
				if fatal {
					return nil
				}
				if !admitted {
					continue
				}
				if !syncState.isLive() {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeSyncIncomplete, "sync incomplete", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				if voice == nil {
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeUnavailable, "voice unavailable", true, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					continue
				}
				req, ok := parseVoiceStateSetData(envelope.Data)
				if !ok {
					malformedCommands++
					if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeInvalidParameters, "invalid voice.state.set payload", false, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0
				commandCtx, cancel := context.WithTimeout(context.Background(), websocketCommandTimeout)
				reply, err := voice.SetVoiceStateWS(commandCtx, ref, req)
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, envelope.RequestID, envelope.Type, err) {
						return nil
					}
					continue
				}
				if !pump.EnqueueResponse(response, webSocketVoiceStateSetFrame(envelope.RequestID, reply)) {
					coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
					return nil
				}

			default:
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
				return nil
			}
		}
	}
}

// reserveWSCommand validates request_id, reserves one bounded response slot,
// and applies the per-connection command rate limiter.
func reserveWSCommand(coordinator *ConnectionCoordinator, ref ControlConnectionRef, pump *webSocketWritePump, tracker *webSocketRequestTracker, limiter *webSocketCommandLimiter, envelope webSocketClientEnvelope, rateLimitViolations *int) (slot *webSocketResponseSlot, admitted, fatal bool) {
	if !requestIDPattern.MatchString(envelope.RequestID) {
		coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
		return nil, false, true
	}
	if !tracker.Reserve(envelope.RequestID) {
		coordinator.BeginDisconnect(ref, websocketCloseProtocol, "duplicate request id")
		return nil, false, true
	}
	response := pump.ReserveResponse(tracker, envelope.RequestID)
	if response == nil {
		coordinator.BeginDisconnect(ref, websocketCloseSlow, "response lane full")
		return nil, false, true
	}
	if !limiter.Allow() {
		*rateLimitViolations++
		if !enqueueCommandError(pump, response, envelope.RequestID, envelope.Type, api.CodeRateLimited, "rate limited", true, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
			return nil, false, true
		}
		if *rateLimitViolations >= websocketRateLimitCloseLimit {
			coordinator.BeginDisconnect(ref, websocketCloseAbuse, "command rate limited")
			return nil, false, true
		}
		return nil, false, false
	}
	*rateLimitViolations = 0
	return response, true, false
}

// handleVoiceCommandError maps voice signaling failures to correlated
// command.error frames or terminal auth close when the connection expired.
func handleVoiceCommandError(coordinator *ConnectionCoordinator, ref ControlConnectionRef, pump *webSocketWritePump, response *webSocketResponseSlot, requestID, commandType string, err error) bool {
	if cmdErr, ok := errors.AsType[*WSCommandError](err); ok {
		if !enqueueCommandError(pump, response, requestID, commandType, cmdErr.Code, cmdErr.Message, cmdErr.Retryable, cmdErr.Data) {
			coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
			return true
		}
		return false
	}
	switch {
	case errors.Is(err, ErrConnectionNotActive), errors.Is(err, ErrConnectionUnauthorized):
		response.release()
		coordinator.BeginDisconnect(ref, websocketCloseExpired, "unauthorized")
		return true
	case errors.Is(err, ErrCommandQueueFull), errors.Is(err, context.DeadlineExceeded):
		if !enqueueCommandError(pump, response, requestID, commandType, api.CodeOverloaded, "server overloaded", true, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
			return true
		}
		return false
	default:
		if !enqueueCommandError(pump, response, requestID, commandType, api.CodeInternal, "voice command failed", true, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseSlow, "writer unavailable")
			return true
		}
		return false
	}
}

// wsSyncState coordinates the sync FSM between the WS read loop and async
// EventBus resync downgrades (visibility_changed / slow_consumer).
type wsSyncState struct {
	mu                       sync.Mutex
	phase                    syncPhase
	currentSyncID            uint64
	resyncRounds             int
	resyncTriggeredForSyncID uint64
}

func (s *wsSyncState) isLive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.phase == syncPhaseLive
}

type webSocketRequestTracker struct {
	mu   sync.Mutex
	used map[string]struct{}
}

func newWebSocketRequestTracker() *webSocketRequestTracker {
	return &webSocketRequestTracker{used: make(map[string]struct{}, MaxWebSocketResponseItems)}
}

func (t *webSocketRequestTracker) Reserve(requestID string) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.used) >= MaxWebSocketResponseItems {
		return false
	}
	if _, exists := t.used[requestID]; exists {
		return false
	}
	t.used[requestID] = struct{}{}
	return true
}

func (t *webSocketRequestTracker) Release(requestID string) {
	if t != nil {
		t.mu.Lock()
		delete(t.used, requestID)
		t.mu.Unlock()
	}
}

type webSocketClientEnvelope struct {
	Type      string          `json:"type"`
	RequestID string          `json:"request_id"`
	Data      json.RawMessage `json:"data"`
}

type webSocketCommandLimiter struct {
	mu     sync.Mutex
	now    func() time.Time
	tokens float64
	last   time.Time
}

func newWebSocketCommandLimiter(now func() time.Time) *webSocketCommandLimiter {
	if now == nil {
		now = time.Now
	}
	current := now()
	return &webSocketCommandLimiter{now: now, tokens: websocketCommandBurst, last: current}
}

func (l *webSocketCommandLimiter) Allow() bool {
	if l == nil {
		return false
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
		l.tokens = min(websocketCommandBurst, l.tokens+elapsed*websocketCommandRate)
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

type syncDeadline struct {
	mu          sync.Mutex
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
	timer       *time.Timer
	stopped     bool
	revision    uint64
}

func newSyncDeadline(coordinator *ConnectionCoordinator, ref ControlConnectionRef) *syncDeadline {
	return &syncDeadline{coordinator: coordinator, ref: ref}
}

func (d *syncDeadline) Schedule(after time.Duration) {
	if d == nil || after <= 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.revision++
	revision := d.revision
	d.timer = time.AfterFunc(after, func() {
		d.expire(revision)
	})
}

func (d *syncDeadline) expire(revision uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.stopped && d.revision == revision {
		d.coordinator.BeginDisconnect(d.ref, websocketCloseSync, "sync timeout")
	}
}

func (d *syncDeadline) Stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.stopped = true
	d.revision++
	if d.timer != nil {
		d.timer.Stop()
	}
	d.mu.Unlock()
}

type authLeaseTimer struct {
	mu          sync.Mutex
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
	timer       *time.Timer
	stopped     bool
}

func newAuthLeaseTimer(coordinator *ConnectionCoordinator, ref ControlConnectionRef) *authLeaseTimer {
	return &authLeaseTimer{coordinator: coordinator, ref: ref}
}

func (t *authLeaseTimer) Schedule(lease AuthLease) {
	if t == nil || lease.Revision == 0 || lease.ExpiresAt <= 0 {
		return
	}
	nowMS := time.Now().UnixMilli()
	delay := time.Duration(lease.ExpiresAt-nowMS) * time.Millisecond
	if delay < 0 {
		delay = 0
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(delay, func() {
		now := time.Now().UnixMilli()
		if now < lease.ExpiresAt {
			t.rescheduleAfter(lease, max(time.Duration(lease.ExpiresAt-now)*time.Millisecond, time.Millisecond))
			return
		}
		t.coordinator.ExpireAuthLease(t.ref, lease, now)
	})
	t.mu.Unlock()
}

func (t *authLeaseTimer) rescheduleAfter(lease AuthLease, delay time.Duration) {
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(delay, func() {
		now := time.Now().UnixMilli()
		if now < lease.ExpiresAt {
			t.rescheduleAfter(lease, max(time.Duration(lease.ExpiresAt-now)*time.Millisecond, time.Millisecond))
			return
		}
		t.coordinator.ExpireAuthLease(t.ref, lease, now)
	})
	t.mu.Unlock()
}

func (t *authLeaseTimer) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.stopped = true
	if t.timer != nil {
		t.timer.Stop()
	}
	t.mu.Unlock()
}

func runWebSocketPings(pump *webSocketWritePump, stop <-chan struct{}) {
	ticker := time.NewTicker(websocketPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pump.RequestPing()
		case <-stop:
			return
		case <-pump.Done():
			return
		}
	}
}

type syncHelloPayload struct {
	SyncID          uint64
	Cursor          string
	InitialPresence *Presence
}

func parseSyncHelloData(data json.RawMessage) (syncHelloPayload, bool) {
	var raw struct {
		SyncID          *uint64 `json:"sync_id"`
		Cursor          *string `json:"cursor"`
		InitialPresence *struct {
			Status   *string           `json:"status"`
			Activity *PresenceActivity `json:"activity"`
		} `json:"initial_presence"`
	}
	if len(data) == 0 || json.Unmarshal(data, &raw) != nil || raw.SyncID == nil {
		return syncHelloPayload{}, false
	}
	cursor := ""
	if raw.Cursor != nil {
		cursor = *raw.Cursor
	}
	var initial *Presence
	if raw.InitialPresence != nil {
		if raw.InitialPresence.Status == nil {
			return syncHelloPayload{}, false
		}
		p := Presence{
			Status:   *raw.InitialPresence.Status,
			Activity: clonePresenceActivity(raw.InitialPresence.Activity),
		}
		initial = &p
	}
	return syncHelloPayload{
		SyncID:          *raw.SyncID,
		Cursor:          cursor,
		InitialPresence: initial,
	}, true
}

func authUpdateToken(data json.RawMessage) (string, bool) {
	var update struct {
		AccessToken string `json:"access_token"`
	}
	if len(data) == 0 || json.Unmarshal(data, &update) != nil || update.AccessToken == "" {
		return "", false
	}
	return update.AccessToken, true
}

func presenceSetData(data json.RawMessage) (string, *PresenceActivity, bool) {
	var set struct {
		Status   *string           `json:"status"`
		Activity *PresenceActivity `json:"activity"`
	}
	if len(data) == 0 || json.Unmarshal(data, &set) != nil || set.Status == nil {
		return "", nil, false
	}
	return *set.Status, clonePresenceActivity(set.Activity), true
}

func parseVoiceJoinData(data json.RawMessage) (VoiceJoinRequest, bool) {
	var raw struct {
		ChannelID              string `json:"channel_id"`
		ExpectedVoiceSessionID string `json:"expected_voice_session_id"`
		ForceNew               bool   `json:"force_new"`
		SelfMuted              *bool  `json:"self_muted"`
		SelfDeafened           *bool  `json:"self_deafened"`
	}
	if len(data) == 0 || json.Unmarshal(data, &raw) != nil || raw.ChannelID == "" {
		return VoiceJoinRequest{}, false
	}
	channelID, err := strconv.ParseInt(raw.ChannelID, 10, 64)
	if err != nil || channelID <= 0 || strconv.FormatInt(channelID, 10) != raw.ChannelID {
		return VoiceJoinRequest{}, false
	}
	if raw.ExpectedVoiceSessionID != "" {
		if _, ok := parseHex16(raw.ExpectedVoiceSessionID); !ok {
			return VoiceJoinRequest{}, false
		}
	}
	return VoiceJoinRequest{
		ChannelID:              channelID,
		ExpectedVoiceSessionID: raw.ExpectedVoiceSessionID,
		ForceNew:               raw.ForceNew,
		SelfMuted:              raw.SelfMuted,
		SelfDeafened:           raw.SelfDeafened,
	}, true
}

func parseVoiceStateSetData(data json.RawMessage) (VoiceStateSetRequest, bool) {
	var raw struct {
		SelfMuted    *bool `json:"self_muted"`
		SelfDeafened *bool `json:"self_deafened"`
	}
	if len(data) == 0 || json.Unmarshal(data, &raw) != nil || raw.SelfMuted == nil || raw.SelfDeafened == nil {
		return VoiceStateSetRequest{}, false
	}
	normalized := (VoiceSelfState{
		SelfMuted:    *raw.SelfMuted,
		SelfDeafened: *raw.SelfDeafened,
	}).Normalized()
	return VoiceStateSetRequest{
		SelfMuted:    normalized.SelfMuted,
		SelfDeafened: normalized.SelfDeafened,
	}, true
}

func parseVoiceSessionOnlyData(data json.RawMessage) (string, bool) {
	var raw struct {
		VoiceSessionID string `json:"voice_session_id"`
	}
	if len(data) == 0 || json.Unmarshal(data, &raw) != nil {
		return "", false
	}
	if _, ok := parseHex16(raw.VoiceSessionID); !ok {
		return "", false
	}
	return raw.VoiceSessionID, true
}

func parseHex16(raw string) ([16]byte, bool) {
	if len(raw) != 32 || strings.ToLower(raw) != raw {
		return [16]byte{}, false
	}
	var out [16]byte
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil || out == [16]byte{} {
		return [16]byte{}, false
	}
	return out, true
}

func webSocketReadyFrame(ref ControlConnectionRef, accessExpiresAt, serverTime int64) []byte {
	expiresIn := accessExpiresAt - serverTime
	if expiresIn < 0 {
		expiresIn = 0
	}
	encoded, _ := json.Marshal(struct {
		Type string `json:"type"`
		Data struct {
			ControlConnectionID string `json:"control_connection_id"`
			AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
			AccessExpiresAt     int64  `json:"access_expires_at"`
			ServerTime          int64  `json:"server_time"`
		} `json:"data"`
	}{
		Type: "connection.ready",
		Data: struct {
			ControlConnectionID string `json:"control_connection_id"`
			AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
			AccessExpiresAt     int64  `json:"access_expires_at"`
			ServerTime          int64  `json:"server_time"`
		}{
			ControlConnectionID: ref.IDHex(),
			AccessExpiresInMS:   expiresIn,
			AccessExpiresAt:     accessExpiresAt,
			ServerTime:          serverTime,
		},
	})
	return encoded
}

func webSocketSyncRequiredFrame(syncID uint64, reason string, jitterMS int) []byte {
	encoded, _ := json.Marshal(struct {
		Type string `json:"type"`
		Data struct {
			SyncID   uint64 `json:"sync_id"`
			Reason   string `json:"reason"`
			JitterMS int    `json:"jitter_ms,omitempty"`
		} `json:"data"`
	}{
		Type: "sync.required",
		Data: struct {
			SyncID   uint64 `json:"sync_id"`
			Reason   string `json:"reason"`
			JitterMS int    `json:"jitter_ms,omitempty"`
		}{SyncID: syncID, Reason: reason, JitterMS: jitterMS},
	})
	return encoded
}

func webSocketAuthUpdatedFrame(requestID string, accessExpiresAt, serverTime int64) []byte {
	expiresIn := accessExpiresAt - serverTime
	if expiresIn < 0 {
		expiresIn = 0
	}
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType       string `json:"command_type"`
			AccessExpiresInMS int64  `json:"access_expires_in_ms"`
			AccessExpiresAt   int64  `json:"access_expires_at"`
			ServerTime        int64  `json:"server_time"`
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType       string `json:"command_type"`
			AccessExpiresInMS int64  `json:"access_expires_in_ms"`
			AccessExpiresAt   int64  `json:"access_expires_at"`
			ServerTime        int64  `json:"server_time"`
		}{
			CommandType:       "auth.update",
			AccessExpiresInMS: expiresIn,
			AccessExpiresAt:   accessExpiresAt,
			ServerTime:        serverTime,
		},
	})
	return encoded
}

func webSocketPresenceUpdatedFrame(requestID string, commandID int64) []byte {
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
			CommandID   string `json:"command_id"`
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
			CommandID   string `json:"command_id"`
		}{CommandType: "presence.set", CommandID: strconv.FormatInt(commandID, 10)},
	})
	return encoded
}

func webSocketVoiceJoinFrame(requestID string, reply VoiceJoinReply) []byte {
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
			VoiceJoinReply
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
			VoiceJoinReply
		}{CommandType: "voice.join", VoiceJoinReply: reply},
	})
	return encoded
}

func webSocketVoiceAttachFrame(requestID string, reply VoiceAttachReply) []byte {
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
			VoiceAttachReply
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
			VoiceAttachReply
		}{CommandType: "voice.attach", VoiceAttachReply: reply},
	})
	return encoded
}

func webSocketVoiceLeaveFrame(requestID string) []byte {
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
		}{CommandType: "voice.leave"},
	})
	return encoded
}

func webSocketVoiceStateSetFrame(requestID string, reply VoiceStateSetReply) []byte {
	encoded, _ := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
			VoiceStateSetReply
		} `json:"data"`
	}{
		Type:      "command.ok",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
			VoiceStateSetReply
		}{CommandType: "voice.state.set", VoiceStateSetReply: reply},
	})
	return encoded
}

func webSocketAuthRevokedFrame(reason string) []byte {
	encoded, _ := json.Marshal(struct {
		Type string `json:"type"`
		Data struct {
			Reason string `json:"reason"`
		} `json:"data"`
	}{Type: "auth.revoked", Data: struct {
		Reason string `json:"reason"`
	}{Reason: reason}})
	return encoded
}

func enqueueCommandError(pump *webSocketWritePump, response *webSocketResponseSlot, requestID, commandType, code, message string, retryable bool, data any) bool {
	encoded, err := json.Marshal(struct {
		Type      string `json:"type"`
		RequestID string `json:"request_id"`
		Data      struct {
			CommandType string `json:"command_type"`
			Code        string `json:"code"`
			Message     string `json:"message"`
			Retryable   bool   `json:"retryable"`
			Data        any    `json:"data,omitempty"`
		} `json:"data"`
	}{
		Type:      "command.error",
		RequestID: requestID,
		Data: struct {
			CommandType string `json:"command_type"`
			Code        string `json:"code"`
			Message     string `json:"message"`
			Retryable   bool   `json:"retryable"`
			Data        any    `json:"data,omitempty"`
		}{CommandType: commandType, Code: code, Message: message, Retryable: retryable, Data: data},
	})
	return err == nil && pump.EnqueueResponse(response, encoded)
}

func requestSourceIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func bearerAccessToken(header string) (string, bool) {
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func webSocketAuthenticationError(err error) error {
	switch {
	case errors.Is(err, ErrConnectionAdmissionClosed):
		return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "server shutting down", 2)
	case errors.Is(err, ErrControlConnectionLimit), errors.Is(err, ErrSourceConnectionLimit):
		return api.NewRetryableError(api.CodeOverloaded, http.StatusServiceUnavailable, "control connection capacity reached", 2)
	case errors.Is(err, ErrWSAccountBanned):
		return api.NewError(api.CodeAccountBanned, http.StatusForbidden, "account is banned")
	case errors.Is(err, ErrWSTokenExpired):
		return api.NewError(api.CodeTokenExpired, http.StatusUnauthorized, "access token expired")
	default:
		return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
	}
}

type webSocketWritePump struct {
	conn *websocket.Conn

	state         *webSocketStateLane
	telemetry     *webSocketTelemetryLane
	responses     *webSocketResponseLane
	pings         chan struct{}
	pongs         chan []byte
	terminal      chan webSocketTerminal
	terminalMu    sync.Mutex
	terminalItems int
	terminalBytes int
	done          chan struct{}
	force         sync.Once
}

type webSocketSyncConnection struct {
	ref          ControlConnectionRef
	pump         *webSocketWritePump
	coordinator  *ConnectionCoordinator
	syncState    *wsSyncState
	syncDeadline *syncDeadline
}

func (c *webSocketSyncConnection) ControlRef() ControlConnectionRef {
	if c == nil {
		return ControlConnectionRef{}
	}
	return c.ref
}

func (c *webSocketSyncConnection) ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool {
	return c != nil && c.pump != nil && c.pump.ApplyStateBatch(revoked, items)
}

func (c *webSocketSyncConnection) ClearStateLane() {
	if c != nil && c.pump != nil {
		c.pump.ClearStateLane()
	}
}

// RequireResync downgrades a Live connection into ResyncRequired for syncID,
// clearing stale state-lane frames and enqueuing sync.required without killing
// the WebSocket or voice session. Falls back to 4006 only if the write pump is
// already dead.
func (c *webSocketSyncConnection) RequireResync(syncID uint64, reason string, jitterMS int) {
	if c == nil || c.pump == nil || c.syncState == nil {
		return
	}
	c.syncState.mu.Lock()
	if syncID != c.syncState.currentSyncID {
		c.syncState.mu.Unlock()
		return
	}
	c.syncState.phase = syncPhaseResyncRequired
	c.syncState.resyncTriggeredForSyncID = syncID
	c.syncState.resyncRounds = 1
	if c.syncDeadline != nil {
		c.syncDeadline.Schedule(websocketResyncTimeout)
	}
	c.pump.ClearStateLane()
	enqueued := c.pump.Enqueue(webSocketSyncRequiredFrame(syncID, reason, jitterMS))
	c.syncState.mu.Unlock()
	if !enqueued {
		c.DisconnectSlowConsumer()
	}
}

func (c *webSocketSyncConnection) DisconnectSlowConsumer() {
	if c == nil || c.coordinator == nil {
		return
	}
	c.coordinator.BeginDisconnect(c.ref, websocketCloseSlow, "slow consumer")
}

type webSocketTerminal struct {
	status int
	reason string
	frame  []byte
	close  bool
}

type webSocketResponseLane struct {
	mu    sync.Mutex
	items int
	bytes int
	queue chan webSocketResponse
}

type webSocketResponse struct {
	frame []byte
	slot  *webSocketResponseSlot
}

type webSocketResponseSlot struct {
	lane      *webSocketResponseLane
	tracker   *webSocketRequestTracker
	requestID string
	once      sync.Once
}

type webSocketStateLane struct {
	mu     sync.Mutex
	items  int
	bytes  int
	queue  []webSocketStateFrame
	head   int
	ready  chan struct{}
	closed bool
}

type webSocketStateFrame struct {
	item  StateQueueItem
	bytes int
}

type webSocketTelemetryLane struct {
	mu     sync.Mutex
	frame  []byte
	ready  chan struct{}
	closed bool
}

func newWebSocketTelemetryLane() *webSocketTelemetryLane {
	return &webSocketTelemetryLane{ready: make(chan struct{}, 1)}
}

func (l *webSocketTelemetryLane) store(frame []byte) bool {
	if l == nil || len(frame) == 0 || len(frame) > MaxWebSocketTelemetryBytes {
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.frame = copyFrame
	select {
	case l.ready <- struct{}{}:
	default:
	}
	return true
}

func (l *webSocketTelemetryLane) claim() ([]byte, bool) {
	if l == nil {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.frame) == 0 {
		return nil, false
	}
	frame := l.frame
	l.frame = nil
	return frame, true
}

func (l *webSocketTelemetryLane) close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	l.frame = nil
	l.mu.Unlock()
}

func newWebSocketStateLane() *webSocketStateLane {
	return &webSocketStateLane{ready: make(chan struct{}, 1)}
}

func (l *webSocketStateLane) enqueue(frame []byte) bool {
	return l.applyBatch(nil, []StateQueueItem{{Frame: frame, Policy: StateDeliveryControl}})
}

// clear discards every unclaimed frame currently queued in the state lane
// without closing the lane, establishing the TCP FIFO barrier for resync.
func (l *webSocketStateLane) clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if !l.closed && l.head < len(l.queue) {
		for _, frame := range l.queue[l.head:] {
			l.items--
			l.bytes -= frame.bytes
		}
		clear(l.queue[l.head:])
		l.queue = l.queue[:0]
		l.head = 0
	}
	l.mu.Unlock()
}

func (l *webSocketStateLane) applyBatch(revoked []Scope, items []StateQueueItem) bool {
	if l == nil || (len(items) != 0 && !stateItemBatchWithinLimits(items)) {
		return false
	}
	batch := make([]webSocketStateFrame, len(items))
	batchBytes := 0
	for index, item := range cloneStateQueueItems(items) {
		batch[index] = webSocketStateFrame{item: item, bytes: len(item.Frame)}
		batchBytes += len(item.Frame)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.pruneLocked(revoked)
	if l.items+len(batch) > MaxWebSocketStateItems || l.bytes+batchBytes > MaxWebSocketStateBytes {
		return false
	}
	l.queue = append(l.queue, batch...)
	l.items += len(batch)
	l.bytes += batchBytes
	l.signalLocked()
	return true
}

func (l *webSocketStateLane) pruneLocked(revoked []Scope) {
	if len(revoked) == 0 || l.head >= len(l.queue) {
		return
	}
	revokedSet := scopesToSet(revoked)
	kept := l.queue[:0]
	for _, frame := range l.queue[l.head:] {
		if frame.item.Policy == StateDeliveryVisibleAfter {
			if _, remove := revokedSet[frame.item.Scope]; remove {
				l.items--
				l.bytes -= frame.bytes
				continue
			}
		}
		kept = append(kept, frame)
	}
	clear(l.queue[len(kept):])
	l.queue = kept
	l.head = 0
}

func (l *webSocketStateLane) claim() (webSocketStateFrame, bool) {
	if l == nil {
		return webSocketStateFrame{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.head >= len(l.queue) {
		return webSocketStateFrame{}, false
	}
	frame := l.queue[l.head]
	l.queue[l.head] = webSocketStateFrame{}
	l.head++
	if l.head == len(l.queue) {
		l.queue = l.queue[:0]
		l.head = 0
	} else if l.head >= MaxWebSocketStateItems/2 {
		remaining := copy(l.queue, l.queue[l.head:])
		clear(l.queue[remaining:])
		l.queue = l.queue[:remaining]
		l.head = 0
	}
	if l.head < len(l.queue) {
		l.signalLocked()
	}
	return frame, true
}

func (l *webSocketStateLane) release(frame webSocketStateFrame) {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.items--
	l.bytes -= frame.bytes
	l.mu.Unlock()
}

func (l *webSocketStateLane) close() {
	if l == nil {
		return
	}
	l.stop()
	l.mu.Lock()
	l.items = 0
	l.bytes = 0
	l.mu.Unlock()
}

func (l *webSocketStateLane) stop() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		for _, frame := range l.queue[l.head:] {
			l.items--
			l.bytes -= frame.bytes
		}
		clear(l.queue[l.head:])
		l.queue = nil
		l.head = 0
	}
	l.mu.Unlock()
}

func (l *webSocketStateLane) signalLocked() {
	select {
	case l.ready <- struct{}{}:
	default:
	}
}

func newWebSocketResponseLane() *webSocketResponseLane {
	return &webSocketResponseLane{queue: make(chan webSocketResponse, MaxWebSocketResponseItems)}
}

func (l *webSocketResponseLane) reserve() *webSocketResponseSlot {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.items >= MaxWebSocketResponseItems || l.bytes+maxWebSocketResponseFrameBytes > MaxWebSocketResponseBytes {
		return nil
	}
	l.items++
	l.bytes += maxWebSocketResponseFrameBytes
	return &webSocketResponseSlot{lane: l}
}

func (s *webSocketResponseSlot) release() {
	if s == nil || s.lane == nil {
		return
	}
	s.once.Do(func() {
		s.lane.mu.Lock()
		s.lane.items--
		s.lane.bytes -= maxWebSocketResponseFrameBytes
		s.lane.mu.Unlock()
		s.tracker.Release(s.requestID)
	})
}

func (l *webSocketResponseLane) releaseQueued() {
	if l == nil {
		return
	}
	for {
		select {
		case response := <-l.queue:
			response.slot.release()
		default:
			return
		}
	}
}

func newWebSocketWritePump(conn *websocket.Conn) *webSocketWritePump {
	pump := &webSocketWritePump{
		conn:      conn,
		state:     newWebSocketStateLane(),
		telemetry: newWebSocketTelemetryLane(),
		responses: newWebSocketResponseLane(),
		pings:     make(chan struct{}, 1),
		pongs:     make(chan []byte, 2),
		terminal:  make(chan webSocketTerminal, MaxWebSocketTerminalItems),
		done:      make(chan struct{}),
	}
	go pump.run()
	return pump
}

func (p *webSocketWritePump) ReserveResponse(tracker *webSocketRequestTracker, requestID string) *webSocketResponseSlot {
	if p == nil {
		tracker.Release(requestID)
		return nil
	}
	select {
	case <-p.done:
		tracker.Release(requestID)
		return nil
	default:
		slot := p.responses.reserve()
		if slot == nil {
			tracker.Release(requestID)
			return nil
		}
		slot.tracker = tracker
		slot.requestID = requestID
		return slot
	}
}

func (p *webSocketWritePump) EnqueueResponse(response *webSocketResponseSlot, frame []byte) bool {
	if p == nil || response == nil || response.lane != p.responses || len(frame) == 0 || len(frame) > maxWebSocketResponseFrameBytes {
		response.release()
		return false
	}
	queued := webSocketResponse{frame: append([]byte(nil), frame...), slot: response}
	select {
	case <-p.done:
		response.release()
		return false
	case p.responses.queue <- queued:
		return true
	}
}

func (p *webSocketWritePump) Enqueue(frame []byte) bool {
	if p == nil || len(frame) == 0 {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.state.enqueue(frame)
}

func (p *webSocketWritePump) ClearStateLane() {
	if p == nil {
		return
	}
	p.state.clear()
}

func (p *webSocketWritePump) EnqueueVoiceStats(frame []byte) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.telemetry.store(frame)
}

func (p *webSocketWritePump) ApplyStateBatch(revoked []Scope, items []StateQueueItem) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
	}
	return p.state.applyBatch(revoked, items)
}

func (p *webSocketWritePump) RequestPing() {
	if p == nil {
		return
	}
	select {
	case p.pings <- struct{}{}:
	case <-p.done:
	default:
	}
}

func (p *webSocketWritePump) RequestPong(payload []byte) {
	if p == nil {
		return
	}
	copyPayload := append([]byte(nil), payload...)
	select {
	case p.pongs <- copyPayload:
	case <-p.done:
	default:
	}
}

func (p *webSocketWritePump) RequestClose(statusCode int, reason string) {
	if p == nil {
		return
	}
	p.state.stop()
	terminal := webSocketTerminal{status: statusCode, reason: reason, close: true}
	p.enqueueTerminal(terminal)
}

func (p *webSocketWritePump) RequestAuthRevoked(reason string, statusCode int) {
	if p == nil {
		return
	}
	p.state.stop()
	p.enqueueTerminal(webSocketTerminal{frame: webSocketAuthRevokedFrame(reason)})
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

func (p *webSocketWritePump) enqueueTerminal(terminal webSocketTerminal) {
	if p == nil || (!terminal.close && (len(terminal.frame) == 0 || len(terminal.frame) > MaxWebSocketTerminalBytes)) {
		return
	}
	select {
	case <-p.done:
		return
	default:
	}
	p.terminalMu.Lock()
	bytes := len(terminal.frame)
	if p.terminalItems >= MaxWebSocketTerminalItems || p.terminalBytes+bytes > MaxWebSocketTerminalBytes {
		p.terminalMu.Unlock()
		return
	}
	p.terminalItems++
	p.terminalBytes += bytes
	p.terminalMu.Unlock()
	select {
	case p.terminal <- terminal:
	case <-p.done:
		p.releaseTerminal(terminal)
	default:
		p.releaseTerminal(terminal)
	}
}

func (p *webSocketWritePump) releaseTerminal(terminal webSocketTerminal) {
	p.terminalMu.Lock()
	p.terminalItems--
	p.terminalBytes -= len(terminal.frame)
	p.terminalMu.Unlock()
}

func (p *webSocketWritePump) ForceClose() {
	if p == nil {
		return
	}
	p.force.Do(func() { _ = p.conn.Close() })
}

func (p *webSocketWritePump) Done() <-chan struct{} {
	if p == nil {
		return nil
	}
	return p.done
}

func (p *webSocketWritePump) run() {
	defer func() {
		p.state.close()
		p.telemetry.close()
		p.responses.releaseQueued()
		p.releaseQueuedTerminal()
		close(p.done)
	}()
	controlTurn := 0
	for {
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		default:
		}
		controlSent := false
		for offset := 0; offset < 3 && !controlSent; offset++ {
			lane := (controlTurn + offset) % 3
			switch lane {
			case 0:
				select {
				case response := <-p.responses.queue:
					if !p.writeFrame(response.frame) {
						response.slot.release()
						return
					}
					response.slot.release()
					controlTurn = 1
					controlSent = true
				default:
				}
			case 1:
				select {
				case payload := <-p.pongs:
					if !p.writeControl(websocket.PongMessage, payload) {
						return
					}
					controlTurn = 2
					controlSent = true
				default:
				}
			case 2:
				select {
				case <-p.pings:
					if !p.writeControl(websocket.PingMessage, nil) {
						return
					}
					controlTurn = 0
					controlSent = true
				default:
				}
			}
		}
		if frame, ok := p.state.claim(); ok {
			if !p.writeFrame(frame.item.Frame) {
				p.state.release(frame)
				return
			}
			p.state.release(frame)
			continue
		}
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		case response := <-p.responses.queue:
			if !p.writeFrame(response.frame) {
				response.slot.release()
				return
			}
			response.slot.release()
		case <-p.pings:
			if !p.writeControl(websocket.PingMessage, nil) {
				return
			}
		case payload := <-p.pongs:
			if !p.writeControl(websocket.PongMessage, payload) {
				return
			}
		case <-p.state.ready:
			frame, ok := p.state.claim()
			if !ok {
				continue
			}
			if !p.writeFrame(frame.item.Frame) {
				p.state.release(frame)
				return
			}
			p.state.release(frame)
		case <-p.telemetry.ready:
			frame, ok := p.telemetry.claim()
			if !ok {
				continue
			}
			if !p.writeFrame(frame) {
				return
			}
		}
	}
}

func (p *webSocketWritePump) runTerminal(terminal webSocketTerminal) {
	for {
		p.releaseTerminal(terminal)
		if terminal.close {
			p.closeTerminal(terminal)
			return
		}
		if !p.writeFrame(terminal.frame) {
			return
		}
		terminal = <-p.terminal
	}
}

func (p *webSocketWritePump) releaseQueuedTerminal() {
	for {
		select {
		case terminal := <-p.terminal:
			p.releaseTerminal(terminal)
		default:
			return
		}
	}
}

func (p *webSocketWritePump) writeFrame(frame []byte) bool {
	deadline := time.Now().Add(websocketWriteDeadline)
	if err := p.conn.SetWriteDeadline(deadline); err != nil || p.conn.WriteMessage(websocket.TextMessage, frame) != nil {
		p.ForceClose()
		return false
	}
	return true
}

func (p *webSocketWritePump) writeControl(messageType int, payload []byte) bool {
	if err := p.conn.WriteControl(messageType, payload, time.Now().Add(websocketWriteDeadline)); err != nil {
		p.ForceClose()
		return false
	}
	return true
}

func (p *webSocketWritePump) closeTerminal(terminal webSocketTerminal) {
	_ = p.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(terminal.status, terminal.reason), time.Now().Add(websocketWriteDeadline))
	p.ForceClose()
}
