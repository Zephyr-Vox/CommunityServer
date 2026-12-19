package realtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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

func requireVoiceServerReady(
	coordinator *ConnectionCoordinator,
	ref ControlConnectionRef,
	pump *webSocketWritePump,
	response *webSocketResponseSlot,
	syncState *wsSyncState,
	frame WSFrame,
	serverID string,
	voice VoiceCommandHandler,
	malformedCommands *int,
) (ok, fatal bool) {
	reqServerID := ""
	if frame.Meta != nil {
		reqServerID = frame.Meta.ServerID
	}
	if reqServerID == "" {
		*malformedCommands++
		if !enqueueWSError(pump, response, frame.ID, frame.Name, "", api.CodeInvalidParameters, "meta.server_id is required", false, 0, map[string]any{"fields": map[string]string{"server_id": "is required"}}) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return false, true
		}
		if *malformedCommands >= websocketMalformedCommandLimit {
			coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
			return false, true
		}
		return false, false
	}
	if reqServerID != serverID {
		if !enqueueWSError(pump, response, frame.ID, frame.Name, reqServerID, api.CodeServerNotFound, "server not found", false, 0, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return false, true
		}
		return false, false
	}
	if !syncState.isLive() {
		if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeSyncResyncRequired, "sync subscription required", true, 0, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return false, true
		}
		return false, false
	}
	if voice == nil {
		if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeUnavailable, "voice unavailable", true, 1000, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return false, true
		}
		return false, false
	}
	return true, false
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

func authUpdateTerminalError(err error) (code, msg string, closeCode int, closeReason string) {
	switch {
	case errors.Is(err, ErrWSTokenExpired):
		return api.CodeTokenExpired, "access token expired", websocketCloseExpired, "token_expired"
	case errors.Is(err, ErrWSAccountBanned):
		return api.CodeAccountBanned, "account is banned", websocketCloseRevoked, "banned"
	case errors.Is(err, ErrWSRemoteAccountUnavailable):
		return api.CodeRemoteAccountUnavailable, "remote account unavailable", websocketCloseRevoked, "remote_account_unavailable"
	case errors.Is(err, ErrWSMethodDisabled):
		return api.CodeMethodDisabled, "authentication method disabled", websocketCloseRevoked, "method_disabled"
	case errors.Is(err, ErrWSAuthRevoked):
		return api.CodeUnauthorized, "authentication revoked", websocketCloseRevoked, "auth_revoked"
	default:
		return api.CodeUnauthorized, "unauthorized", websocketCloseRevoked, "unauthorized"
	}
}

type reserveOutcome uint8

const (
	reserveOK reserveOutcome = iota
	reserveDuplicate
	reserveTooManyInflight
)

// reserveWSCommand validates frame.ID, distinguishes duplicate active IDs (4000)
// from exceeding max_inflight_commands (op:"err" sync.too_many_inflight), and
// enforces the per-connection command rate limiter.
func reserveWSCommand(
	coordinator *ConnectionCoordinator,
	ref ControlConnectionRef,
	pump *webSocketWritePump,
	tracker *webSocketRequestTracker,
	limiter *webSocketCommandLimiter,
	frame WSFrame,
	rateLimitViolations *int,
) (slot *webSocketResponseSlot, admitted, fatal bool) {
	if !requestIDPattern.MatchString(frame.ID) {
		coordinator.BeginDisconnect(ref, websocketCloseProtocol, "protocol error")
		return nil, false, true
	}
	serverID := ""
	if frame.Meta != nil {
		serverID = frame.Meta.ServerID
	}
	switch tracker.Reserve(frame.ID) {
	case reserveDuplicate:
		coordinator.BeginDisconnect(ref, websocketCloseProtocol, "duplicate request id")
		return nil, false, true
	case reserveTooManyInflight:
		errFrame := mustEncodeWSError(frame.ID, frame.Name, serverID, api.CodeSyncTooManyInflight, "too many inflight commands", true, 500, nil)
		if !pump.EnqueueOverflowError(errFrame) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "response lane full")
			return nil, false, true
		}
		return nil, false, false
	}
	response := pump.ReserveResponse(tracker, frame.ID)
	if response == nil {
		errFrame := mustEncodeWSError(frame.ID, frame.Name, serverID, api.CodeSyncTooManyInflight, "too many inflight commands", true, 500, nil)
		if !pump.EnqueueOverflowError(errFrame) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "response lane full")
			return nil, false, true
		}
		return nil, false, false
	}
	if !limiter.Allow() {
		*rateLimitViolations++
		if !enqueueWSError(pump, response, frame.ID, frame.Name, serverID, api.CodeRateLimited, "rate limited", true, 1000, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return nil, false, true
		}
		if *rateLimitViolations >= websocketRateLimitCloseLimit {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "command rate limited")
			return nil, false, true
		}
		return nil, false, false
	}
	*rateLimitViolations = 0
	return response, true, false
}

func handleVoiceCommandError(
	coordinator *ConnectionCoordinator,
	ref ControlConnectionRef,
	pump *webSocketWritePump,
	response *webSocketResponseSlot,
	requestID, commandName, serverID string,
	err error,
) bool {
	if cmdErr, ok := errors.AsType[*WSCommandError](err); ok {
		if !enqueueWSError(pump, response, requestID, commandName, serverID, cmdErr.Code, cmdErr.Message, cmdErr.Retryable, cmdErr.RetryAfterMS, cmdErr.Details) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return true
		}
		return false
	}
	switch {
	case errors.Is(err, ErrConnectionNotActive), errors.Is(err, ErrConnectionUnauthorized):
		response.release()
		coordinator.BeginDisconnect(ref, websocketCloseRevoked, "unauthorized")
		return true
	case errors.Is(err, ErrCommandQueueFull), errors.Is(err, context.DeadlineExceeded):
		if !enqueueWSError(pump, response, requestID, commandName, serverID, api.CodeOverloaded, "server overloaded", true, 1000, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return true
		}
		return false
	default:
		if !enqueueWSError(pump, response, requestID, commandName, serverID, api.CodeInternal, "voice command failed", false, 0, nil) {
			coordinator.BeginDisconnect(ref, websocketCloseBackpressure, "writer unavailable")
			return true
		}
		return false
	}
}

type wsSyncState struct {
	mu                       sync.Mutex
	phase                    syncPhase
	currentSubGen            uint64
	resyncRounds             int
	resyncTriggeredForSubGen uint64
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

func (t *webSocketRequestTracker) Reserve(requestID string) reserveOutcome {
	if t == nil {
		return reserveTooManyInflight
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, exists := t.used[requestID]; exists {
		return reserveDuplicate
	}
	if len(t.used) >= MaxWebSocketResponseItems {
		return reserveTooManyInflight
	}
	t.used[requestID] = struct{}{}
	return reserveOK
}

func (t *webSocketRequestTracker) Release(requestID string) {
	if t != nil {
		t.mu.Lock()
		delete(t.used, requestID)
		t.mu.Unlock()
	}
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

// syncDeadline manages the hello/resync timeout timer cleanly across multiple
// Live <-> ResyncRequired cycles. Cancel disarms the active timer without
// closing the object so subsequent RequireResync cycles always arm fresh timers;
// Close permanently disables it when the connection exits.
type syncDeadline struct {
	mu          sync.Mutex
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
	timer       *time.Timer
	closed      bool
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
	if d.closed {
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
	if !d.closed && d.revision == revision {
		d.coordinator.BeginDisconnect(d.ref, websocketCloseSync, "sync timeout")
	}
}

// Cancel disarms any pending sync timer without permanently disabling Schedule.
func (d *syncDeadline) Cancel() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.revision++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
	d.mu.Unlock()
}

// Close permanently stops the sync timer during connection teardown.
func (d *syncDeadline) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.closed = true
	d.revision++
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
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

type syncSubscribePayload struct {
	Cursor          string
	InitialPresence *Presence
}

func parseSyncSubscribeBody(body json.RawMessage) (syncSubscribePayload, bool) {
	var raw struct {
		Cursor          *string `json:"cursor"`
		InitialPresence *struct {
			Status   *string           `json:"status"`
			Activity *PresenceActivity `json:"activity"`
		} `json:"initial_presence"`
	}
	if len(body) == 0 || json.Unmarshal(body, &raw) != nil {
		return syncSubscribePayload{}, false
	}
	cursor := ""
	if raw.Cursor != nil {
		cursor = *raw.Cursor
	}
	var initial *Presence
	if raw.InitialPresence != nil {
		if raw.InitialPresence.Status == nil {
			return syncSubscribePayload{}, false
		}
		p := Presence{
			Status:   *raw.InitialPresence.Status,
			Activity: clonePresenceActivity(raw.InitialPresence.Activity),
		}
		initial = &p
	}
	return syncSubscribePayload{
		Cursor:          cursor,
		InitialPresence: initial,
	}, true
}

func authUpdateToken(body json.RawMessage) (string, bool) {
	var update struct {
		AccessToken string `json:"access_token"`
	}
	if len(body) == 0 || json.Unmarshal(body, &update) != nil || update.AccessToken == "" {
		return "", false
	}
	return update.AccessToken, true
}

func presenceSetData(body json.RawMessage) (string, *PresenceActivity, bool) {
	var set struct {
		Status   *string           `json:"status"`
		Activity *PresenceActivity `json:"activity"`
	}
	if len(body) == 0 || json.Unmarshal(body, &set) != nil || set.Status == nil {
		return "", nil, false
	}
	return *set.Status, clonePresenceActivity(set.Activity), true
}

func parseVoiceJoinData(body json.RawMessage) (VoiceJoinRequest, bool) {
	var raw struct {
		ChannelID    string `json:"channel_id"`
		ForceNew     bool   `json:"force_new"`
		SelfMuted    *bool  `json:"self_muted"`
		SelfDeafened *bool  `json:"self_deafened"`
	}
	if len(body) == 0 || json.Unmarshal(body, &raw) != nil || raw.ChannelID == "" {
		return VoiceJoinRequest{}, false
	}
	channelID, err := strconv.ParseInt(raw.ChannelID, 10, 64)
	if err != nil || channelID <= 0 || strconv.FormatInt(channelID, 10) != raw.ChannelID {
		return VoiceJoinRequest{}, false
	}
	return VoiceJoinRequest{
		ChannelID:    channelID,
		ForceNew:     raw.ForceNew,
		SelfMuted:    raw.SelfMuted,
		SelfDeafened: raw.SelfDeafened,
	}, true
}

func parseVoiceAttachData(body json.RawMessage) (VoiceAttachRequest, bool) {
	var raw struct {
		VoiceSessionID string `json:"voice_session_id"`
		SelfMuted      *bool  `json:"self_muted"`
		SelfDeafened   *bool  `json:"self_deafened"`
	}
	if len(body) == 0 || json.Unmarshal(body, &raw) != nil {
		return VoiceAttachRequest{}, false
	}
	if _, ok := parseHex16(raw.VoiceSessionID); !ok {
		return VoiceAttachRequest{}, false
	}
	return VoiceAttachRequest{
		VoiceSessionID: raw.VoiceSessionID,
		SelfMuted:      raw.SelfMuted,
		SelfDeafened:   raw.SelfDeafened,
	}, true
}

func parseVoiceLeaveData(body json.RawMessage) (VoiceLeaveRequest, bool) {
	if len(body) == 0 {
		return VoiceLeaveRequest{}, true
	}
	var raw struct {
		VoiceSessionID *string `json:"voice_session_id"`
	}
	if json.Unmarshal(body, &raw) != nil {
		return VoiceLeaveRequest{}, false
	}
	if raw.VoiceSessionID == nil || *raw.VoiceSessionID == "" {
		return VoiceLeaveRequest{}, true
	}
	if _, ok := parseHex16(*raw.VoiceSessionID); !ok {
		return VoiceLeaveRequest{}, false
	}
	return VoiceLeaveRequest{VoiceSessionID: *raw.VoiceSessionID}, true
}

func parseVoiceStateSetData(body json.RawMessage) (VoiceStateSetRequest, bool) {
	var raw struct {
		VoiceSessionID *string `json:"voice_session_id"`
		SelfMuted      *bool   `json:"self_muted"`
		SelfDeafened   *bool   `json:"self_deafened"`
	}
	if len(body) == 0 || json.Unmarshal(body, &raw) != nil {
		return VoiceStateSetRequest{}, false
	}
	if raw.SelfMuted == nil && raw.SelfDeafened == nil {
		return VoiceStateSetRequest{}, false
	}
	sessionID := ""
	if raw.VoiceSessionID != nil && *raw.VoiceSessionID != "" {
		if _, ok := parseHex16(*raw.VoiceSessionID); !ok {
			return VoiceStateSetRequest{}, false
		}
		sessionID = *raw.VoiceSessionID
	}
	return VoiceStateSetRequest{
		VoiceSessionID: sessionID,
		SelfMuted:      raw.SelfMuted,
		SelfDeafened:   raw.SelfDeafened,
	}, true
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
	expiresIn := max(accessExpiresAt-serverTime, int64(0))
	encoded, _ := encodeWSFrame("event", "", "connection.ready", &WSFrameMeta{
		TS: serverTime,
	}, struct {
		ControlConnectionID string `json:"control_connection_id"`
		AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
		AccessExpiresAt     int64  `json:"access_expires_at"`
		ServerTime          int64  `json:"server_time"`
	}{
		ControlConnectionID: ref.IDHex(),
		AccessExpiresInMS:   expiresIn,
		AccessExpiresAt:     accessExpiresAt,
		ServerTime:          serverTime,
	})
	return encoded
}

func webSocketSyncRequiredFrame(serverID, streamEpoch, reason string, jitterMS int, ts int64) []byte {
	encoded, _ := encodeWSFrame("event", "", "sync.required", &WSFrameMeta{
		ServerID:    serverID,
		StreamEpoch: streamEpoch,
		TS:          ts,
	}, struct {
		Reason   string `json:"reason"`
		JitterMS int    `json:"jitter_ms"`
	}{
		Reason:   reason,
		JitterMS: jitterMS,
	})
	return encoded
}

func webSocketAuthRevokedFrame(reason string) []byte {
	encoded, _ := encodeWSFrame("event", "", "auth.revoked", &WSFrameMeta{
		TS: time.Now().UnixMilli(),
	}, struct {
		Reason string `json:"reason"`
	}{Reason: reason})
	return encoded
}

func enqueueWSOK(pump *webSocketWritePump, response *webSocketResponseSlot, id, name string, meta *WSFrameMeta, body any) bool {
	encoded, err := encodeWSFrame("ok", id, name, meta, body)
	if err != nil {
		response.release()
		return false
	}
	return pump.EnqueueResponse(response, encoded)
}

func enqueueWSError(pump *webSocketWritePump, response *webSocketResponseSlot, id, name, serverID, code, message string, retryable bool, retryAfterMS int64, details any) bool {
	encoded := mustEncodeWSError(id, name, serverID, code, message, retryable, retryAfterMS, details)
	return pump.EnqueueResponse(response, encoded)
}

func mustEncodeWSError(id, name, serverID, code, message string, retryable bool, retryAfterMS int64, details any) []byte {
	var meta *WSFrameMeta
	if serverID != "" {
		meta = &WSFrameMeta{ServerID: serverID, TS: time.Now().UnixMilli()}
	} else {
		meta = &WSFrameMeta{TS: time.Now().UnixMilli()}
	}
	encoded, _ := encodeWSFrame("err", id, name, meta, WSErrorBody{
		Code:         code,
		Message:      message,
		Retryable:    retryable,
		RetryAfterMS: retryAfterMS,
		Details:      details,
	})
	return encoded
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

type webSocketSyncConnection struct {
	ref          ControlConnectionRef
	serverID     string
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

// RequireResync downgrades a Live connection into ResyncRequired for subGen,
// resetting resyncRounds symmetrically to 0, re-arming the reusable syncDeadline
// timer, clearing stale state-lane frames (while preserving queued command
// replies), and enqueuing op:"event" name:"sync.required".
func (c *webSocketSyncConnection) RequireResync(subGen uint64, reason string, jitterMS int, streamEpoch string) {
	if c == nil || c.pump == nil || c.syncState == nil {
		return
	}
	c.syncState.mu.Lock()
	if subGen != c.syncState.currentSubGen {
		c.syncState.mu.Unlock()
		return
	}
	c.syncState.phase = syncPhaseResyncRequired
	c.syncState.resyncTriggeredForSubGen = subGen
	c.syncState.resyncRounds = 0
	if c.syncDeadline != nil {
		c.syncDeadline.Schedule(websocketResyncTimeout)
	}
	c.pump.ClearStateLane()
	enqueued := c.pump.Enqueue(webSocketSyncRequiredFrame(c.serverID, streamEpoch, reason, jitterMS, time.Now().UnixMilli()))
	c.syncState.mu.Unlock()
	if !enqueued {
		c.DisconnectSlowConsumer()
	}
}

func (c *webSocketSyncConnection) DisconnectSlowConsumer() {
	if c == nil || c.coordinator == nil {
		return
	}
	c.coordinator.BeginDisconnect(c.ref, websocketCloseBackpressure, "slow consumer")
}

// webSocketWritePump owns all writes to one WebSocket connection.
// State events AND correlated command replies share a single FIFO ordered lane
// so any state event published by a command is guaranteed to be written to TCP
// strictly before that command's op:"ok" reply (eliminating priority inversion).
type webSocketWritePump struct {
	conn *websocket.Conn

	ordered       *webSocketOrderedLane
	telemetry     *webSocketTelemetryLane
	pings         chan struct{}
	pongs         chan []byte
	terminal      chan webSocketTerminal
	terminalMu    sync.Mutex
	terminalItems int
	terminalBytes int
	done          chan struct{}
	force         sync.Once
}

type webSocketTerminal struct {
	status int
	reason string
	frame  []byte
	close  bool
}

type webSocketResponseSlot struct {
	lane      *webSocketOrderedLane
	tracker   *webSocketRequestTracker
	requestID string
	once      sync.Once
}

func (s *webSocketResponseSlot) release() {
	if s == nil || s.lane == nil {
		return
	}
	s.once.Do(func() {
		s.lane.releaseReservedResponse()
		s.tracker.Release(s.requestID)
	})
}

// webSocketOrderedLane is a single FIFO queue carrying both state/control
// events and command replies with separate capacity budgets.
type webSocketOrderedLane struct {
	mu              sync.Mutex
	stateItems      int
	stateBytes      int
	respReserved    int
	overflowPending int
	queue           []webSocketOrderedFrame
	head            int
	ready           chan struct{}
	closed          bool
}

type webSocketOrderedFrame struct {
	item     StateQueueItem
	bytes    int
	overflow bool
}

func newWebSocketOrderedLane() *webSocketOrderedLane {
	return &webSocketOrderedLane{ready: make(chan struct{}, 1)}
}

func (l *webSocketOrderedLane) reserveResponse() *webSocketResponseSlot {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.respReserved >= MaxWebSocketResponseItems {
		return nil
	}
	l.respReserved++
	return &webSocketResponseSlot{lane: l}
}

func (l *webSocketOrderedLane) releaseReservedResponse() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.respReserved > 0 {
		l.respReserved--
	}
	l.mu.Unlock()
}

func (l *webSocketOrderedLane) enqueueResponse(slot *webSocketResponseSlot, frame []byte) bool {
	if l == nil || slot == nil || slot.lane != l || len(frame) == 0 || len(frame) > maxWebSocketResponseFrameSize {
		slot.release()
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		slot.release()
		return false
	}
	l.queue = append(l.queue, webSocketOrderedFrame{
		item: StateQueueItem{
			Frame:     copyFrame,
			Policy:    StateDeliveryResponse,
			OnWritten: slot.release,
		},
		bytes: len(copyFrame),
	})
	l.signalLocked()
	l.mu.Unlock()
	return true
}

func (l *webSocketOrderedLane) enqueueOverflowError(frame []byte) bool {
	if l == nil || len(frame) == 0 || len(frame) > maxWebSocketResponseFrameSize {
		return false
	}
	copyFrame := append([]byte(nil), frame...)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.overflowPending >= maxWebSocketInflightOverflow {
		return false
	}
	l.overflowPending++
	l.queue = append(l.queue, webSocketOrderedFrame{
		item: StateQueueItem{
			Frame:  copyFrame,
			Policy: StateDeliveryResponse,
		},
		bytes:    len(copyFrame),
		overflow: true,
	})
	l.signalLocked()
	return true
}

func (l *webSocketOrderedLane) enqueueControl(frame []byte) bool {
	return l.applyBatch(nil, []StateQueueItem{{Frame: frame, Policy: StateDeliveryControl}})
}

// clearState discards every unclaimed non-response frame currently queued in
// the ordered lane without removing queued command replies.
func (l *webSocketOrderedLane) clearState() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if !l.closed && l.head < len(l.queue) {
		kept := l.queue[:0]
		for _, frame := range l.queue[l.head:] {
			if frame.item.Policy == StateDeliveryResponse {
				kept = append(kept, frame)
				continue
			}
			l.stateItems--
			l.stateBytes -= frame.bytes
		}
		clear(l.queue[len(kept):])
		l.queue = kept
		l.head = 0
	}
	l.mu.Unlock()
}

func (l *webSocketOrderedLane) applyBatch(revoked []Scope, items []StateQueueItem) bool {
	if l == nil || (len(items) != 0 && !stateItemBatchWithinLimits(items)) {
		return false
	}
	batch := make([]webSocketOrderedFrame, len(items))
	stateCount := 0
	stateBytes := 0
	for index, item := range cloneStateQueueItems(items) {
		batch[index] = webSocketOrderedFrame{item: item, bytes: len(item.Frame)}
		if item.Policy != StateDeliveryResponse {
			stateCount++
			stateBytes += len(item.Frame)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.pruneLocked(revoked)
	if l.stateItems+stateCount > MaxWebSocketStateItems || l.stateBytes+stateBytes > MaxWebSocketStateBytes {
		return false
	}
	l.queue = append(l.queue, batch...)
	l.stateItems += stateCount
	l.stateBytes += stateBytes
	if len(batch) > 0 {
		l.signalLocked()
	}
	return true
}

func (l *webSocketOrderedLane) pruneLocked(revoked []Scope) {
	if len(revoked) == 0 || l.head >= len(l.queue) {
		return
	}
	revokedSet := scopesToSet(revoked)
	kept := l.queue[:0]
	for _, frame := range l.queue[l.head:] {
		if frame.item.Policy == StateDeliveryVisibleAfter {
			if _, remove := revokedSet[frame.item.Scope]; remove {
				l.stateItems--
				l.stateBytes -= frame.bytes
				continue
			}
		}
		kept = append(kept, frame)
	}
	clear(l.queue[len(kept):])
	l.queue = kept
	l.head = 0
}

func (l *webSocketOrderedLane) claim() (webSocketOrderedFrame, bool) {
	if l == nil {
		return webSocketOrderedFrame{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || l.head >= len(l.queue) {
		return webSocketOrderedFrame{}, false
	}
	frame := l.queue[l.head]
	l.queue[l.head] = webSocketOrderedFrame{}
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

func (l *webSocketOrderedLane) finish(frame webSocketOrderedFrame) {
	if l == nil {
		return
	}
	l.mu.Lock()
	if frame.overflow {
		if l.overflowPending > 0 {
			l.overflowPending--
		}
	} else if frame.item.Policy != StateDeliveryResponse {
		l.stateItems--
		l.stateBytes -= frame.bytes
	}
	l.mu.Unlock()
	if frame.item.OnWritten != nil {
		frame.item.OnWritten()
	}
}

func (l *webSocketOrderedLane) stop() {
	if l == nil {
		return
	}
	var callbacks []func()
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		for _, frame := range l.queue[l.head:] {
			if frame.item.OnWritten != nil {
				callbacks = append(callbacks, frame.item.OnWritten)
			}
		}
		clear(l.queue[l.head:])
		l.queue = nil
		l.head = 0
		l.stateItems = 0
		l.stateBytes = 0
		l.overflowPending = 0
	}
	l.mu.Unlock()
	for _, fn := range callbacks {
		fn()
	}
}

func (l *webSocketOrderedLane) signalLocked() {
	select {
	case l.ready <- struct{}{}:
	default:
	}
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

func newWebSocketWritePump(conn *websocket.Conn) *webSocketWritePump {
	pump := &webSocketWritePump{
		conn:      conn,
		ordered:   newWebSocketOrderedLane(),
		telemetry: newWebSocketTelemetryLane(),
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
		slot := p.ordered.reserveResponse()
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
	if p == nil || response == nil {
		if response != nil {
			response.release()
		}
		return false
	}
	select {
	case <-p.done:
		response.release()
		return false
	default:
		return p.ordered.enqueueResponse(response, frame)
	}
}

func (p *webSocketWritePump) EnqueueOverflowError(frame []byte) bool {
	if p == nil {
		return false
	}
	select {
	case <-p.done:
		return false
	default:
		return p.ordered.enqueueOverflowError(frame)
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
	return p.ordered.enqueueControl(frame)
}

func (p *webSocketWritePump) ClearStateLane() {
	if p == nil {
		return
	}
	p.ordered.clearState()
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
	return p.ordered.applyBatch(revoked, items)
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
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

func (p *webSocketWritePump) RequestAuthRevoked(reason string, statusCode int) {
	if p == nil {
		return
	}
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{frame: webSocketAuthRevokedFrame(reason)})
	p.enqueueTerminal(webSocketTerminal{status: statusCode, reason: reason, close: true})
}

// RequestTerminalErrorAndClose writes errFrame before the WebSocket close frame.
func (p *webSocketWritePump) RequestTerminalErrorAndClose(errFrame []byte, statusCode int, reason string) {
	if p == nil {
		return
	}
	p.ordered.stop()
	p.enqueueTerminal(webSocketTerminal{frame: append([]byte(nil), errFrame...)})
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
		p.ordered.stop()
		p.telemetry.close()
		p.releaseQueuedTerminal()
		close(p.done)
	}()
	pingTurn := 0
	for {
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		default:
		}
		// Service RFC 6455 control frames (Pong/Ping) without preempting state
		// events vs command replies (both live together in p.ordered).
		controlSent := false
		for offset := 0; offset < 2 && !controlSent; offset++ {
			lane := (pingTurn + offset) % 2
			switch lane {
			case 0:
				select {
				case payload := <-p.pongs:
					if !p.writeControl(websocket.PongMessage, payload) {
						return
					}
					pingTurn = 1
					controlSent = true
				default:
				}
			case 1:
				select {
				case <-p.pings:
					if !p.writeControl(websocket.PingMessage, nil) {
						return
					}
					pingTurn = 0
					controlSent = true
				default:
				}
			}
		}
		if frame, ok := p.ordered.claim(); ok {
			if !p.writeFrame(frame.item.Frame) {
				p.ordered.finish(frame)
				return
			}
			p.ordered.finish(frame)
			continue
		}
		select {
		case terminal := <-p.terminal:
			p.runTerminal(terminal)
			return
		case <-p.pings:
			if !p.writeControl(websocket.PingMessage, nil) {
				return
			}
		case payload := <-p.pongs:
			if !p.writeControl(websocket.PongMessage, payload) {
				return
			}
		case <-p.ordered.ready:
			frame, ok := p.ordered.claim()
			if !ok {
				continue
			}
			if !p.writeFrame(frame.item.Frame) {
				p.ordered.finish(frame)
				return
			}
			p.ordered.finish(frame)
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
