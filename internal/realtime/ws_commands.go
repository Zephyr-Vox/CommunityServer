package realtime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"zephyr.vox/server/ce/internal/api"
)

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
