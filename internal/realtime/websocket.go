package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
)

const (
	// MaxInboundWebSocketMessage is the fixed Protocol v2 inbound frame limit.
	MaxInboundWebSocketMessage = 64 << 10
	// MaxWebSocketStateItems and MaxWebSocketStateBytes bound regular
	// state/control delivery on the shared ordered FIFO lane.
	MaxWebSocketStateItems = 256
	MaxWebSocketStateBytes = 1 << 20
	// MaxWebSocketTelemetryBytes bounds the one latest-only voice.stats frame.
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

	// MaxWebSocketResponseItems and MaxWebSocketResponseBytes bound active
	// inflight command replies on the shared ordered FIFO lane.
	MaxWebSocketResponseItems     = 16
	MaxWebSocketResponseBytes     = 64 << 10
	maxWebSocketInflightOverflow  = 4
	maxWebSocketResponseFrameSize = MaxWebSocketResponseBytes / MaxWebSocketResponseItems
	MaxWebSocketTerminalItems     = 2
	MaxWebSocketTerminalBytes     = 8 << 10

	websocketMalformedCommandLimit = 3
	websocketRateLimitCloseLimit   = 3

	// Protocol v2 consolidated WebSocket close codes (§7.6).
	websocketCloseProtocol     = 4000
	websocketCloseExpired      = 4001
	websocketCloseRevoked      = 4002
	websocketCloseBackpressure = 4003
	websocketCloseSync         = 4004
	websocketCloseShutdown     = websocket.CloseGoingAway
)

var (
	// ErrWSAccountBanned signals a locally banned account.
	ErrWSAccountBanned = errors.New("realtime: ws account banned")
	// ErrWSRemoteAccountUnavailable signals a remote ZephyrPass account disabled/deleted.
	ErrWSRemoteAccountUnavailable = errors.New("realtime: ws remote account unavailable")
	// ErrWSMethodDisabled signals an auth source disabled by server auth.mode.
	ErrWSMethodDisabled = errors.New("realtime: ws auth method disabled")
	// ErrWSTokenExpired signals an expired access token.
	ErrWSTokenExpired = errors.New("realtime: ws token expired")
	// ErrWSAuthRevoked signals a revoked login session or auth_version mismatch.
	ErrWSAuthRevoked = errors.New("realtime: ws auth revoked")
	// ErrWSUnauthorized signals an invalid or mismatched access token.
	ErrWSUnauthorized = errors.New("realtime: ws unauthorized")
	// ErrWSTransient signals a temporary server/database error during auth.update.
	ErrWSTransient = errors.New("realtime: ws transient error")
)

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

// WSCommandError carries a Protocol v2 structured error for op:"err" frames.
type WSCommandError struct {
	Code         string
	Message      string
	Retryable    bool
	RetryAfterMS int64
	Details      any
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
	ChannelID    int64
	ForceNew     bool
	SelfMuted    *bool
	SelfDeafened *bool
}

// VoiceJoinReply is the Protocol v2 ok body of a WS voice.join command.
type VoiceJoinReply struct {
	CommandID      int64         `json:"-"`
	Action         string        `json:"action"`
	VoiceSessionID string        `json:"voice_session_id"`
	ChannelID      string        `json:"channel_id"`
	Endpoint       VoiceEndpoint `json:"endpoint"`
	Encrypted      bool          `json:"encrypted"`
	Key            string        `json:"key,omitempty"`
	MaxPayload     int           `json:"max_payload"`
	SelfMuted      bool          `json:"self_muted"`
	SelfDeafened   bool          `json:"self_deafened"`
}

// VoiceAttachRequest is the validated payload of a WS voice.attach command.
type VoiceAttachRequest struct {
	VoiceSessionID string
	SelfMuted      *bool
	SelfDeafened   *bool
}

// VoiceAttachReply is the Protocol v2 ok body of a WS voice.attach command.
type VoiceAttachReply struct {
	CommandID      int64         `json:"-"`
	VoiceSessionID string        `json:"voice_session_id"`
	ChannelID      string        `json:"channel_id"`
	Endpoint       VoiceEndpoint `json:"endpoint"`
	Encrypted      bool          `json:"encrypted"`
	MaxPayload     int           `json:"max_payload"`
	SelfMuted      bool          `json:"self_muted"`
	SelfDeafened   bool          `json:"self_deafened"`
}

// VoiceLeaveRequest is the validated payload of a WS voice.leave command.
// VoiceSessionID is optional; when empty, the active voice session is left.
type VoiceLeaveRequest struct {
	VoiceSessionID string
}

// VoiceStateSetRequest is the validated partial-patch payload of voice.state.set.
type VoiceStateSetRequest struct {
	VoiceSessionID string
	SelfMuted      *bool
	SelfDeafened   *bool
}

// VoiceStateSetReply is the Protocol v2 ok body of voice.state.set.
type VoiceStateSetReply struct {
	CommandID    int64 `json:"-"`
	SelfMuted    bool  `json:"self_muted"`
	SelfDeafened bool  `json:"self_deafened"`
}

// VoiceCommandHandler executes WebSocket voice signaling commands for a live
// control connection.
type VoiceCommandHandler interface {
	JoinVoiceWS(ctx context.Context, ref ControlConnectionRef, sourceIP string, req VoiceJoinRequest) (VoiceJoinReply, error)
	AttachVoiceWS(ctx context.Context, ref ControlConnectionRef, req VoiceAttachRequest) (VoiceAttachReply, error)
	LeaveVoiceWS(ctx context.Context, ref ControlConnectionRef, req VoiceLeaveRequest) (int64, error)
	SetVoiceStateWS(ctx context.Context, ref ControlConnectionRef, req VoiceStateSetRequest) (VoiceStateSetReply, error)
}

// WebSocketOptions configures optional WebSocket upgrade settings.
type WebSocketOptions struct {
	AllowedOrigins []string
}

// WebSocketHandler mounts GET /api/v2/ws without voice command support (for
// focused realtime transport tests).
func WebSocketHandler(authenticator WebSocketAuthenticator, coordinator *ConnectionCoordinator, upgrades *UpgradeLimiter, syncStrategy func() StateSyncStrategy, lifecycle ControlConnectionPublisher) echo.HandlerFunc {
	return WebSocketHandlerWithOptions(authenticator, coordinator, upgrades, syncStrategy, lifecycle, nil, WebSocketOptions{})
}

// WebSocketHandlerWithVoice mounts GET /api/v2/ws with voice command support
// and default same-origin/native Origin checking.
func WebSocketHandlerWithVoice(authenticator WebSocketAuthenticator, coordinator *ConnectionCoordinator, upgrades *UpgradeLimiter, syncStrategy func() StateSyncStrategy, lifecycle ControlConnectionPublisher, voice VoiceCommandHandler) echo.HandlerFunc {
	return WebSocketHandlerWithOptions(authenticator, coordinator, upgrades, syncStrategy, lifecycle, voice, WebSocketOptions{})
}

// WebSocketHandlerWithOptions is the full Protocol v2 GET /api/v2/ws adapter.
// It uses fixed 5-key WSFrame envelopes, a single FIFO ordered write lane
// eliminating state/reply priority inversion, reusable resync timers,
// explicit CheckOrigin returning JSON ErrorEnvelopes, and server-scoped
// sync.subscribe/sync.unsubscribe multiplexing.
func WebSocketHandlerWithOptions(
	authenticator WebSocketAuthenticator,
	coordinator *ConnectionCoordinator,
	upgrades *UpgradeLimiter,
	syncStrategy func() StateSyncStrategy,
	lifecycle ControlConnectionPublisher,
	voice VoiceCommandHandler,
	opts WebSocketOptions,
) echo.HandlerFunc {
	allowedOrigins := append([]string(nil), opts.AllowedOrigins...)
	upgrader := &websocket.Upgrader{
		// Origin policy is enforced before Upgrade so rejections emit a
		// structured Protocol v2 JSON ErrorEnvelope via api.ErrorHandler.
		CheckOrigin: func(*http.Request) bool { return true },
	}
	return func(c *echo.Context) error {
		if authenticator == nil || coordinator == nil || upgrades == nil || syncStrategy == nil || lifecycle == nil {
			return api.NewError(api.CodeInternal, http.StatusInternalServerError, "WebSocket handler is not initialized")
		}
		if !checkWebSocketOrigin(c.Request(), allowedOrigins) {
			return api.NewError(api.CodeForbidden, http.StatusForbidden, "websocket origin not allowed")
		}
		strategy := syncStrategy()
		if strategy == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		serverID := strategy.ServerID()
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
			// Reject already-expired tokens at handshake (no 5s leeway -> 0ms lease race).
			if identity.AccessExpiresAt <= time.Now().UnixMilli() {
				return ErrWSTokenExpired
			}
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

		conn, err := upgrader.Upgrade(c.Response(), c.Request(), nil)
		if err != nil {
			reservation.Abort()
			return nil
		}
		pump := newWebSocketWritePump(conn)
		ref, lease, err := lifecycle.Activate(c.Request().Context(), reservation, pump, identity.AccessExpiresAt)
		if err != nil {
			resRef := reservation.Ref()
			closeCode := websocketCloseBackpressure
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
			serverID:     serverID,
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
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
			syncDeadline.Close()
			leaseTimer.Stop()
			strategy.OnDisconnect(ref)
			if peerNormalClose.Load() {
				coordinator.BeginDisconnect(ref, int(websocket.CloseNormalClosure), "normal_closure")
			} else {
				coordinator.BeginDisconnect(ref, websocketCloseSync, "eof")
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
					coordinator.BeginDisconnect(ref, websocketCloseSync, "liveness_timeout")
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

			var frame WSFrame
			if err := json.Unmarshal(payload, &frame); err != nil || frame.Op != "cmd" || frame.Name == "" {
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
				return nil
			}
			if err := conn.SetReadDeadline(time.Now().Add(websocketLivenessWindow)); err != nil {
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "read deadline failure")
				return nil
			}

			response, admitted, fatal := reserveWSCommand(coordinator, ref, pump, requestIDs, commands, frame, &rateLimitViolations)
			if fatal {
				return nil
			}
			if !admitted {
				continue
			}

			reqServerID := ""
			if frame.Meta != nil {
				reqServerID = frame.Meta.ServerID
			}

			switch frame.Name {
			case "sync.subscribe":
				if reqServerID == "" {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, "", api.CodeInvalidParameters, "meta.server_id is required", false, 0, map[string]any{"fields": map[string]string{"server_id": "is required"}}) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				if reqServerID != serverID {
					if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeServerNotFound, "server not found", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					continue
				}
				subBody, ok := parseSyncSubscribeBody(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid sync.subscribe payload", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				if subBody.InitialPresence != nil && !validClientPresence(subBody.InitialPresence.Status, subBody.InitialPresence.Activity) {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid initial_presence", false, 0, map[string]any{"fields": map[string]string{"initial_presence": "invalid presence"}}) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				malformedCommands = 0

				syncState.mu.Lock()
				syncState.currentSubGen++
				subGen := syncState.currentSubGen
				syncState.phase = syncPhaseSyncing
				syncState.mu.Unlock()

				result, err := strategy.OnSubscribe(syncConnection, subGen, frame.ID, serverID, subBody.Cursor, response.release)
				if err != nil {
					response.release()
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
						errFrame := mustEncodeWSError(frame.ID, frame.Name, serverID, api.CodeSyncResyncRequired, "full snapshot resync required", true, 0, map[string]any{
							"reason":       result.RequiredReason,
							"jitter_ms":    0,
							"stream_epoch": result.StreamEpoch,
						})
						response.release()
						pump.RequestTerminalErrorAndClose(errFrame, websocketCloseSync, "max resync rounds exceeded")
						coordinator.BeginDisconnect(ref, websocketCloseSync, "max resync rounds exceeded")
						return nil
					}
					syncState.phase = syncPhaseResyncRequired
					syncDeadline.Schedule(websocketResyncTimeout)
					syncState.mu.Unlock()
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeSyncResyncRequired, "full snapshot resync required", true, 0, map[string]any{
						"reason":       result.RequiredReason,
						"jitter_ms":    0,
						"stream_epoch": result.StreamEpoch,
					}) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					continue
				}

				syncState.mu.Lock()
				alreadyResynced := syncState.resyncTriggeredForSubGen == subGen
				if !alreadyResynced {
					syncState.phase = syncPhaseLive
					syncState.resyncRounds = 0
					syncDeadline.Cancel()
				}
				syncState.mu.Unlock()
				if !alreadyResynced {
					lifecycle.OnSyncLive(ref, subBody.InitialPresence)
				}

			case "sync.unsubscribe":
				if reqServerID == "" {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, "", api.CodeInvalidParameters, "meta.server_id is required", false, 0, map[string]any{"fields": map[string]string{"server_id": "is required"}}) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					if malformedCommands >= websocketMalformedCommandLimit {
						coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
						return nil
					}
					continue
				}
				if reqServerID != serverID {
					if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeServerNotFound, "server not found", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					continue
				}
				malformedCommands = 0
				strategy.OnUnsubscribe(ref)
				syncState.mu.Lock()
				syncState.currentSubGen++
				syncState.phase = syncPhaseInitial
				syncState.resyncRounds = 0
				syncDeadline.Cancel()
				syncState.mu.Unlock()
				pump.ClearStateLane()
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{ServerID: serverID, TS: time.Now().UnixMilli()}, struct{}{}) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "auth.update":
				accessToken, ok := authUpdateToken(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, "", api.CodeMalformedRequest, "malformed request", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
					nowMS := time.Now().UnixMilli()
					if identity.AccessExpiresAt <= nowMS {
						return ErrWSTokenExpired
					}
					var renewErr error
					renewed, renewErr = coordinator.RenewAuthLease(ref, identity.AccessExpiresAt, nowMS)
					return renewErr
				})
				cancel()
				if err != nil {
					if errors.Is(err, ErrWSTransient) || errors.Is(err, context.DeadlineExceeded) {
						if !enqueueWSError(pump, response, frame.ID, frame.Name, "", api.CodeUnavailable, "temporary authentication error", true, 1000, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
							return nil
						}
						continue
					}
					response.release()
					errCode, errMsg, closeCode, closeReason := authUpdateTerminalError(err)
					errFrame := mustEncodeWSError(frame.ID, frame.Name, "", errCode, errMsg, false, 0, nil)
					pump.RequestTerminalErrorAndClose(errFrame, closeCode, closeReason)
					coordinator.BeginDisconnect(ref, closeCode, closeReason)
					return nil
				}
				leaseTimer.Schedule(renewed)
				nowMS := time.Now().UnixMilli()
				expiresIn := max(updated.AccessExpiresAt-nowMS, int64(0))
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{TS: nowMS}, struct {
					AccessExpiresInMS int64 `json:"access_expires_in_ms"`
					AccessExpiresAt   int64 `json:"access_expires_at"`
					ServerTime        int64 `json:"server_time"`
				}{
					AccessExpiresInMS: expiresIn,
					AccessExpiresAt:   updated.AccessExpiresAt,
					ServerTime:        nowMS,
				}) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "presence.set":
				if reqServerID != "" && reqServerID != serverID {
					if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeServerNotFound, "server not found", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
						return nil
					}
					continue
				}
				status, activity, ok := presenceSetData(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeMalformedRequest, "malformed request", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
						if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeRateLimited, "rate limited", true, 1000, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
							return nil
						}
					case errors.Is(err, ErrInvalidPresence):
						malformedCommands++
						if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeInvalidParameters, "invalid presence", false, 0, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
							return nil
						}
						if malformedCommands >= websocketMalformedCommandLimit {
							coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
							return nil
						}
					case errors.Is(err, ErrCommandQueueFull), errors.Is(err, context.DeadlineExceeded):
						if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeOverloaded, "server overloaded", true, 1000, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
							return nil
						}
					case errors.Is(err, ErrConnectionNotActive), errors.Is(err, ErrConnectionUnauthorized):
						response.release()
						coordinator.BeginDisconnect(ref, websocketCloseRevoked, "unauthorized")
						return nil
					default:
						if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeInternal, "presence update failed", false, 0, nil) {
							coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
							return nil
						}
					}
					continue
				}
				meta := &WSFrameMeta{
					ServerID:  reqServerID,
					CommandID: commandIDText(result.CommandID),
					TS:        time.Now().UnixMilli(),
				}
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, meta, struct{}{}) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "voice.join":
				if ok, fatal := requireVoiceServerReady(coordinator, ref, pump, response, syncState, frame, serverID, voice, &malformedCommands); fatal {
					return nil
				} else if !ok {
					continue
				}
				req, ok := parseVoiceJoinData(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid voice.join payload", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
					if handleVoiceCommandError(coordinator, ref, pump, response, frame.ID, frame.Name, serverID, err) {
						return nil
					}
					continue
				}
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{
					ServerID:  serverID,
					CommandID: commandIDText(reply.CommandID),
					TS:        time.Now().UnixMilli(),
				}, reply) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "voice.attach":
				if ok, fatal := requireVoiceServerReady(coordinator, ref, pump, response, syncState, frame, serverID, voice, &malformedCommands); fatal {
					return nil
				} else if !ok {
					continue
				}
				req, ok := parseVoiceAttachData(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid voice.attach payload", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
				reply, err := voice.AttachVoiceWS(commandCtx, ref, req)
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, frame.ID, frame.Name, serverID, err) {
						return nil
					}
					continue
				}
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{
					ServerID:  serverID,
					CommandID: commandIDText(reply.CommandID),
					TS:        time.Now().UnixMilli(),
				}, reply) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "voice.leave":
				if ok, fatal := requireVoiceServerReady(coordinator, ref, pump, response, syncState, frame, serverID, voice, &malformedCommands); fatal {
					return nil
				} else if !ok {
					continue
				}
				req, ok := parseVoiceLeaveData(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid voice.leave payload", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
				cmdID, err := voice.LeaveVoiceWS(commandCtx, ref, req)
				cancel()
				if err != nil {
					if handleVoiceCommandError(coordinator, ref, pump, response, frame.ID, frame.Name, serverID, err) {
						return nil
					}
					continue
				}
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{
					ServerID:  serverID,
					CommandID: commandIDText(cmdID),
					TS:        time.Now().UnixMilli(),
				}, struct{}{}) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			case "voice.state.set":
				if ok, fatal := requireVoiceServerReady(coordinator, ref, pump, response, syncState, frame, serverID, voice, &malformedCommands); fatal {
					return nil
				} else if !ok {
					continue
				}
				req, ok := parseVoiceStateSetData(frame.Body)
				if !ok {
					malformedCommands++
					if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeInvalidParameters, "invalid voice.state.set payload", false, 0, nil) {
						coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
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
					if handleVoiceCommandError(coordinator, ref, pump, response, frame.ID, frame.Name, serverID, err) {
						return nil
					}
					continue
				}
				if !enqueueWSOK(pump, response, frame.ID, frame.Name, &WSFrameMeta{
					ServerID:  serverID,
					CommandID: commandIDText(reply.CommandID),
					TS:        time.Now().UnixMilli(),
				}, reply) {
					coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
					return nil
				}

			default:
				response.release()
				coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
				return nil
			}
		}
	}
}

// checkWebSocketOrigin enforces Origin rules before WebSocket upgrade. Native
// clients with no Origin header are always permitted; browser requests require
// either same-origin (when allowed is empty) or an explicit match in allowed.
func checkWebSocketOrigin(r *http.Request, allowed []string) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return false
	}
	if len(allowed) == 0 {
		return strings.EqualFold(parsed.Host, r.Host)
	}
	normalized := strings.ToLower(parsed.Scheme) + "://" + strings.ToLower(parsed.Host)
	for _, entry := range allowed {
		if entry == "*" || entry == normalized {
			return true
		}
	}
	return false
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
	case errors.Is(err, ErrWSRemoteAccountUnavailable):
		return api.NewError(api.CodeRemoteAccountUnavailable, http.StatusForbidden, "remote account unavailable")
	case errors.Is(err, ErrWSMethodDisabled):
		return api.NewError(api.CodeMethodDisabled, http.StatusForbidden, "authentication method disabled")
	case errors.Is(err, ErrWSTokenExpired):
		return api.NewError(api.CodeTokenExpired, http.StatusUnauthorized, "access token expired")
	default:
		return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
	}
}
