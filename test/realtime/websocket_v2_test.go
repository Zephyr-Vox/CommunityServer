package realtime_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

// --- In-memory net.Pipe listener for deterministic backpressure & synctest ---

type pipeAddrConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c *pipeAddrConn) LocalAddr() net.Addr  { return c.local }
func (c *pipeAddrConn) RemoteAddr() net.Addr { return c.remote }

type pipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
	addr      net.Addr
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
		addr:   &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8745},
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	clientRaw, serverRaw := net.Pipe()
	clientAddr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41234}
	serverConn := &pipeAddrConn{Conn: serverRaw, local: l.addr, remote: clientAddr}
	clientConn := &pipeAddrConn{Conn: clientRaw, local: clientAddr, remote: l.addr}
	select {
	case l.conns <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = clientRaw.Close()
		_ = serverRaw.Close()
		return nil, ctx.Err()
	}
}

// --- Configurable WS test harness & stubs ---

type wsTokenRecord struct {
	identity realtime.WebSocketIdentity
	err      error
}

type wsTestAuthenticator struct {
	mu     sync.Mutex
	tokens map[string]wsTokenRecord
}

func newWSTestAuthenticator() *wsTestAuthenticator {
	return &wsTestAuthenticator{tokens: make(map[string]wsTokenRecord)}
}

func (a *wsTestAuthenticator) SetToken(token string, rec wsTokenRecord) {
	a.mu.Lock()
	a.tokens[token] = rec
	a.mu.Unlock()
}

func (a *wsTestAuthenticator) Authenticate(_ context.Context, token string, onAuth func(realtime.WebSocketIdentity) error) (realtime.WebSocketIdentity, error) {
	a.mu.Lock()
	rec, ok := a.tokens[token]
	a.mu.Unlock()
	if !ok {
		return realtime.WebSocketIdentity{}, realtime.ErrWSUnauthorized
	}
	if rec.err != nil {
		return realtime.WebSocketIdentity{}, rec.err
	}
	if err := onAuth(rec.identity); err != nil {
		return realtime.WebSocketIdentity{}, err
	}
	return rec.identity, nil
}

func (a *wsTestAuthenticator) UpdateLease(_ context.Context, token string, expectedUserID, expectedLoginSessionID int64, onAuth func(realtime.WebSocketIdentity) error) (realtime.WebSocketIdentity, error) {
	a.mu.Lock()
	rec, ok := a.tokens[token]
	a.mu.Unlock()
	if !ok {
		return realtime.WebSocketIdentity{}, realtime.ErrWSUnauthorized
	}
	if rec.err != nil {
		return realtime.WebSocketIdentity{}, rec.err
	}
	if rec.identity.UserID != expectedUserID || rec.identity.LoginSessionID != expectedLoginSessionID {
		return realtime.WebSocketIdentity{}, realtime.ErrWSUnauthorized
	}
	if err := onAuth(rec.identity); err != nil {
		return realtime.WebSocketIdentity{}, err
	}
	return rec.identity, nil
}

type wsTestVoiceHandler struct {
	setVoiceState func(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceStateSetRequest) (realtime.VoiceStateSetReply, error)
}

func (h *wsTestVoiceHandler) JoinVoiceWS(context.Context, realtime.ControlConnectionRef, string, realtime.VoiceJoinRequest) (realtime.VoiceJoinReply, error) {
	return realtime.VoiceJoinReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "not configured", Retryable: true}
}

func (h *wsTestVoiceHandler) AttachVoiceWS(context.Context, realtime.ControlConnectionRef, realtime.VoiceAttachRequest) (realtime.VoiceAttachReply, error) {
	return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "not configured", Retryable: true}
}

func (h *wsTestVoiceHandler) LeaveVoiceWS(context.Context, realtime.ControlConnectionRef, realtime.VoiceLeaveRequest) (int64, error) {
	return 0, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "not configured", Retryable: true}
}

func (h *wsTestVoiceHandler) SetVoiceStateWS(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceStateSetRequest) (realtime.VoiceStateSetReply, error) {
	if h.setVoiceState != nil {
		return h.setVoiceState(ctx, ref, req)
	}
	return realtime.VoiceStateSetReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "not configured", Retryable: true}
}

type wsTestHarness struct {
	loader      *staticProjectionLoader
	state       *realtime.StateStore
	publication *realtime.StatePublication
	sequencer   *realtime.PostCommitSequencer
	signer      *realtime.CursorSigner
	eventBus    *realtime.EventBus
	strategy    *realtime.FullSnapshotSyncStrategy
	coordinator *realtime.ConnectionCoordinator
	publisher   *realtime.ConnectionStatePublisher
	auth        *wsTestAuthenticator
	upgrades    *realtime.UpgradeLimiter
	echo        *echo.Echo

	httpSrv  *httptest.Server
	pipeList *pipeListener
	pipeSrv  *http.Server
	pipeDone chan struct{}
}

type wsHarnessOptions struct {
	projection    *store.StateProjection
	usePipe       bool
	wsOpts        realtime.WebSocketOptions
	voice         realtime.VoiceCommandHandler
	snowflakeOpts []snowflake.Option
}

func newWSTestHarness(t *testing.T, opts wsHarnessOptions) *wsTestHarness {
	t.Helper()
	proj := opts.projection
	if proj == nil {
		proj = &store.StateProjection{
			Users: []db.User{
				{ID: 1, AuthSource: store.AuthSourceLocal, Username: "alice", Nickname: "Alice"},
				{ID: 2, AuthSource: store.AuthSourceLocal, Username: "bob", Nickname: "Bob"},
			},
			Groups: []db.ChannelGroup{
				{ID: 10, Name: "Private", Visibility: "private", Version: 1},
			},
			Channels: []db.Channel{
				{ID: 20, Name: "Voice", Mode: "voice", Visibility: "public", Capacity: 16, Version: 1},
			},
			GroupAccess: []db.GroupAccess{
				{ID: 1, GroupID: 10, PrincipalType: "user", UserID: sql.NullInt64{Int64: 1, Valid: true}},
			},
		}
	}
	loader := &staticProjectionLoader{projection: proj}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New(opts.snowflakeOpts...)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, idGen, func(err error) {
		t.Errorf("unexpected sequencer fatal: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	auth := newWSTestAuthenticator()
	auth.SetToken("valid-alice", wsTokenRecord{
		identity: realtime.WebSocketIdentity{
			UserID:          1,
			LoginSessionID:  11,
			DeviceID:        "desktop-1",
			AccessExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
		},
	})
	upgrades := realtime.NewUpgradeLimiter(nil)

	e := echo.New()
	e.HTTPErrorHandler = api.NewErrorHandler(slog.Default())
	e.GET("/api/v2/ws", realtime.WebSocketHandlerWithOptions(
		auth,
		coordinator,
		upgrades,
		func() realtime.StateSyncStrategy { return strategy },
		publisher,
		opts.voice,
		opts.wsOpts,
	))

	h := &wsTestHarness{
		loader:      loader,
		state:       state,
		publication: publication,
		sequencer:   sequencer,
		signer:      signer,
		eventBus:    eventBus,
		strategy:    strategy,
		coordinator: coordinator,
		publisher:   publisher,
		auth:        auth,
		upgrades:    upgrades,
		echo:        e,
	}

	if opts.usePipe {
		h.pipeList = newPipeListener()
		h.pipeSrv = &http.Server{Handler: e}
		h.pipeDone = make(chan struct{})
		go func() {
			defer close(h.pipeDone)
			_ = h.pipeSrv.Serve(h.pipeList)
		}()
	} else {
		h.httpSrv = httptest.NewServer(e)
	}
	return h
}

func (h *wsTestHarness) Close(t *testing.T) {
	t.Helper()
	h.coordinator.StopAdmission()
	h.coordinator.DisconnectAll(websocket.CloseGoingAway, "test shutdown")
	if h.httpSrv != nil {
		h.httpSrv.Close()
	}
	if h.pipeSrv != nil {
		_ = h.pipeList.Close()
		_ = h.pipeSrv.Close()
		<-h.pipeDone
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = h.coordinator.Wait(ctx)
	_ = h.publisher.Close(ctx)
	_ = h.sequencer.Close(ctx)
	h.eventBus.Close()
}

func (h *wsTestHarness) publishEvent(t *testing.T, eventType string, scope realtime.Scope, data []byte, visibilityUserIDs []int64) realtime.PublicationResult {
	t.Helper()
	completion, err := h.sequencer.Submit(context.Background(), realtime.PostCommitCommand{
		QueueBytes: 1,
		Execute: func(ctx context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			candidate, err := h.state.BuildPersistentCandidate(ctx)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate:         candidate,
				VisibilityUserIDs: visibilityUserIDs,
				Events: []realtime.StateEventTemplate{{
					EventType: eventType,
					Scope:     scope,
					Data:      data,
				}},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{}, execution.MarkRuntimeReady()
		},
	})
	if err != nil {
		t.Fatalf("publishEvent(%s): %v", eventType, err)
	}
	return completion.Publication
}

func (h *wsTestHarness) Dial(token string, extraHeaders http.Header) (*websocket.Conn, *http.Response, error) {
	headers := http.Header{}
	for k, vals := range extraHeaders {
		headers[k] = append([]string(nil), vals...)
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	}
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	var wsURL string
	if h.pipeList != nil {
		dialer.NetDialContext = h.pipeList.DialContext
		wsURL = "ws://127.0.0.1:8745/api/v2/ws"
	} else {
		wsURL = "ws" + strings.TrimPrefix(h.httpSrv.URL, "http") + "/api/v2/ws"
	}
	return dialer.Dial(wsURL, headers)
}

func sendWSCommand(t *testing.T, conn *websocket.Conn, id, name string, meta *realtime.WSFrameMeta, body any) {
	t.Helper()
	var rawBody json.RawMessage
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rawBody = encoded
	}
	frame, err := json.Marshal(realtime.WSFrame{
		Op:   "cmd",
		ID:   id,
		Name: name,
		Meta: meta,
		Body: rawBody,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, frame); err != nil {
		t.Fatalf("writeWSCommand(%s, %s): %v", name, id, err)
	}
}

func readWSFrame(t *testing.T, conn *websocket.Conn, timeout time.Duration) realtime.WSFrame {
	t.Helper()
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}
	msgType, payload, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("readWSFrame: %v", err)
	}
	if msgType != websocket.TextMessage {
		t.Fatalf("readWSFrame msgType = %d, want TextMessage", msgType)
	}
	// Assert strict Protocol v2 5-key envelope (zero v1 type/request_id/data keys).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		t.Fatalf("readWSFrame invalid JSON %q: %v", string(payload), err)
	}
	for k := range raw {
		switch k {
		case "op", "id", "name", "meta", "body":
		default:
			t.Fatalf("readWSFrame contains non-v2 key %q: %s", k, string(payload))
		}
	}
	var frame realtime.WSFrame
	if err := json.Unmarshal(payload, &frame); err != nil {
		t.Fatalf("readWSFrame unmarshal: %v", err)
	}
	return frame
}

func decodeWSErrorBody(t *testing.T, frame realtime.WSFrame) realtime.WSErrorBody {
	t.Helper()
	if frame.Op != "err" {
		t.Fatalf("frame op = %q, want err (frame=%+v)", frame.Op, frame)
	}
	var body realtime.WSErrorBody
	if err := json.Unmarshal(frame.Body, &body); err != nil {
		t.Fatalf("decode WSErrorBody: %v (raw=%s)", err, string(frame.Body))
	}
	return body
}

// --- Protocol v2 WebSocket Tests & Targeted Regressions ---

func TestWebSocketSyncSubscribeUnsubscribeAndServerIDValidation(t *testing.T) {
	h := newWSTestHarness(t, wsHarnessOptions{})
	defer h.Close(t)

	conn, resp, err := h.Dial("valid-alice", nil)
	if err != nil {
		t.Fatalf("Dial failed: %v (resp=%v)", err, resp)
	}
	defer func() { _ = conn.Close() }()

	ready := readWSFrame(t, conn, 2*time.Second)
	if ready.Op != "event" || ready.ID != "" || ready.Name != "connection.ready" || ready.Meta == nil || ready.Meta.TS <= 0 {
		t.Fatalf("connection.ready = %+v", ready)
	}
	var readyBody struct {
		ControlConnectionID string `json:"control_connection_id"`
		AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
		AccessExpiresAt     int64  `json:"access_expires_at"`
		ServerTime          int64  `json:"server_time"`
	}
	if err := json.Unmarshal(ready.Body, &readyBody); err != nil {
		t.Fatal(err)
	}
	if len(readyBody.ControlConnectionID) != 32 || readyBody.AccessExpiresInMS <= 0 || readyBody.AccessExpiresAt <= readyBody.ServerTime {
		t.Fatalf("connection.ready body = %+v", readyBody)
	}

	// 1) sync.subscribe without meta.server_id -> request.invalid_parameters
	sendWSCommand(t, conn, "cmd-sub-nosrv001", "sync.subscribe", nil, map[string]any{"cursor": "any"})
	noSrvErr := decodeWSErrorBody(t, readWSFrame(t, conn, 2*time.Second))
	if noSrvErr.Code != api.CodeInvalidParameters {
		t.Fatalf("missing server_id error = %+v, want %s", noSrvErr, api.CodeInvalidParameters)
	}

	// 2) sync.subscribe with wrong server_id -> server.not_found
	sendWSCommand(t, conn, "cmd-sub-wrong001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: "00000000000000000000000000000099"}, map[string]any{"cursor": "any"})
	wrongSrvFrame := readWSFrame(t, conn, 2*time.Second)
	wrongSrvErr := decodeWSErrorBody(t, wrongSrvFrame)
	if wrongSrvErr.Code != api.CodeServerNotFound {
		t.Fatalf("wrong server_id error = %+v, want %s", wrongSrvErr, api.CodeServerNotFound)
	}

	// 3) sync.subscribe with invalid cursor -> sync.resync_required
	sendWSCommand(t, conn, "cmd-sub-badcur01", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": "not-a-cursor"})
	badCurErr := decodeWSErrorBody(t, readWSFrame(t, conn, 2*time.Second))
	if badCurErr.Code != api.CodeSyncResyncRequired || !badCurErr.Retryable {
		t.Fatalf("invalid cursor error = %+v, want retryable %s", badCurErr, api.CodeSyncResyncRequired)
	}

	// 4) Valid sync.subscribe -> op:"ok" with meta.server_id, stream_epoch, geid, cursor
	snap, err := h.strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	sendWSCommand(t, conn, "cmd-sub-valid001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": snap.Cursor})
	okFrame := readWSFrame(t, conn, 2*time.Second)
	if okFrame.Op != "ok" || okFrame.ID != "cmd-sub-valid001" || okFrame.Name != "sync.subscribe" || okFrame.Meta == nil || okFrame.Meta.ServerID != testServerID || okFrame.Meta.StreamEpoch != testEpoch || okFrame.Meta.Cursor == "" {
		t.Fatalf("sync.subscribe ok = %+v", okFrame)
	}

	// Drain the coalesced initial online presence.updated triggered by OnSyncLive.
	initPres := readWSFrame(t, conn, 2*time.Second)
	if initPres.Op != "event" || initPres.Name != "presence.updated" {
		t.Fatalf("expected initial presence.updated, got %+v", initPres)
	}

	// Live state event arrives after subscribe.
	h.publishEvent(t, "server.updated", realtime.Scope{Type: "server"}, []byte(`{}`), nil)
	evFrame := readWSFrame(t, conn, 2*time.Second)
	if evFrame.Op != "event" || evFrame.Name != "server.updated" || evFrame.Meta == nil || evFrame.Meta.ServerID != testServerID || evFrame.Meta.GEID == "" || evFrame.Meta.Cursor == "" {
		t.Fatalf("live state event = %+v", evFrame)
	}

	// 5) sync.unsubscribe with wrong server_id -> server.not_found
	sendWSCommand(t, conn, "cmd-unsub-bad001", "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: "wrong-server"}, map[string]any{})
	unsubBad := decodeWSErrorBody(t, readWSFrame(t, conn, 2*time.Second))
	if unsubBad.Code != api.CodeServerNotFound {
		t.Fatalf("sync.unsubscribe wrong server = %+v, want %s", unsubBad, api.CodeServerNotFound)
	}

	// 6) Valid sync.unsubscribe -> op:"ok", stops delivery without closing WS, allows re-subscribe
	sendWSCommand(t, conn, "cmd-unsub-ok0001", "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{})
	unsubOK := readWSFrame(t, conn, 2*time.Second)
	if unsubOK.Op != "ok" || unsubOK.ID != "cmd-unsub-ok0001" || unsubOK.Name != "sync.unsubscribe" || unsubOK.Meta == nil || unsubOK.Meta.ServerID != testServerID {
		t.Fatalf("sync.unsubscribe ok = %+v", unsubOK)
	}

	// Publish event while unsubscribed; verify it is NOT delivered and we can re-subscribe cleanly.
	h.publishEvent(t, "server.ignored_while_unsubscribed", realtime.Scope{Type: "server"}, []byte(`{}`), nil)
	freshSnap, err := h.strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	sendWSCommand(t, conn, "cmd-sub-resub001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": freshSnap.Cursor})
	resubOK := readWSFrame(t, conn, 2*time.Second)
	if resubOK.Op != "ok" || resubOK.ID != "cmd-sub-resub001" || resubOK.Name != "sync.subscribe" {
		t.Fatalf("re-subscribe after unsubscribe = %+v, want ok without ignored event", resubOK)
	}
}

// TestWebSocketLiveResyncTimeoutFiresAfterPriorLiveTransition is a targeted
// regression test for the syncDeadline.Cancel fix: transitioning to Live must
// cancel the initial hello timer WITHOUT permanently closing syncDeadline, so a
// subsequent Live -> ResyncRequired transition arms a working 15s resync timer
// that closes the connection with 4004 if the client stalls.
func TestWebSocketLiveResyncTimeoutFiresAfterPriorLiveTransition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{
			usePipe:       true,
			snowflakeOpts: []snowflake.Option{snowflake.WithEpoch(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC))},
		})
		defer h.Close(t)

		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatalf("Dial: %v", err)
		}
		defer func() { _ = conn.Close() }()

		ready := readWSFrame(t, conn, 0)
		if ready.Name != "connection.ready" {
			t.Fatalf("first frame = %+v, want connection.ready", ready)
		}

		// Subscribe and transition to Live (invokes syncDeadline.Cancel).
		snap, err := h.strategy.CaptureSnapshot(1)
		if err != nil {
			t.Fatal(err)
		}
		sendWSCommand(t, conn, "cmd-sub-live0001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": snap.Cursor})
		subOK := readWSFrame(t, conn, 0)
		if subOK.Op != "ok" || subOK.Name != "sync.subscribe" {
			t.Fatalf("subscribe reply = %+v", subOK)
		}

		// Drain the coalesced initial online presence.updated so it doesn't interfere.
		onlineEv := readWSFrame(t, conn, 0)
		if onlineEv.Op != "event" || onlineEv.Name != "presence.updated" {
			t.Fatalf("expected initial presence.updated, got %+v", onlineEv)
		}

		// Advance past hello_timeout_ms (10s): connection MUST remain Live (hello timer was cancelled).
		time.Sleep(11 * time.Second)
		synctest.Wait()
		h.publishEvent(t, "server.still_live", realtime.Scope{Type: "server"}, []byte(`{}`), nil)
		stillLive := readWSFrame(t, conn, 0)
		if stillLive.Op != "event" || stillLive.Name != "server.still_live" {
			t.Fatalf("post-hello-timeout frame = %+v, want server.still_live", stillLive)
		}

		// Revoke user 1's visibility to private group 10 -> triggers RequireResync
		// on the Live connection and re-arms syncDeadline for 15s.
		h.loader.projection = &store.StateProjection{
			Users:  h.loader.projection.Users,
			Groups: h.loader.projection.Groups,
		}
		h.publishEvent(t, "access.updated", realtime.Scope{Type: "server"}, []byte(`{"scope":{"kind":"group","id":"10"},"version":2}`), []int64{1})

		resyncReq := readWSFrame(t, conn, 0)
		if resyncReq.Op != "event" || resyncReq.Name != "sync.required" || resyncReq.Meta == nil || resyncReq.Meta.ServerID != testServerID || resyncReq.Meta.StreamEpoch != testEpoch {
			t.Fatalf("sync.required frame = %+v", resyncReq)
		}
		var reqBody struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(resyncReq.Body, &reqBody); err != nil || reqBody.Reason != "visibility_changed" {
			t.Fatalf("sync.required body = %s err=%v", string(resyncReq.Body), err)
		}

		// Client stalls and does NOT re-subscribe. Wait in a read goroutine for
		// the server's 4004 close frame fired by syncDeadline after 15s.
		closeErrCh := make(chan error, 1)
		go func() {
			for {
				_, _, readErr := conn.ReadMessage()
				if readErr != nil {
					closeErrCh <- readErr
					return
				}
			}
		}()

		// At 14s (before 15s resync timeout), connection must not have timed out yet.
		time.Sleep(14 * time.Second)
		synctest.Wait()
		select {
		case earlyErr := <-closeErrCh:
			t.Fatalf("connection closed before 15s resync timeout: %v", earlyErr)
		default:
		}

		// Advance past 15s: syncDeadline must fire and close the socket with 4004.
		time.Sleep(2 * time.Second)
		synctest.Wait()
		select {
		case closeErr := <-closeErrCh:
			var wsClose *websocket.CloseError
			if !errors.As(closeErr, &wsClose) || wsClose.Code != 4004 {
				t.Fatalf("live resync stall close err = %v, want WS close 4004", closeErr)
			}
		default:
			t.Fatal("live resync timeout did NOT close stalled connection after 15s (syncDeadline was permanently stopped?)")
		}
	})
}

// TestWebSocketPresenceSetNotOverwrittenByInitialPresenceCoalesce verifies end-to-end
// over WebSocket that a presence.set sent immediately after sync.subscribe with
// initial_presence is never overwritten when the 1ms online coalesce batch fires.
func TestWebSocketPresenceSetNotOverwrittenByInitialPresenceCoalesce(t *testing.T) {
	h := newWSTestHarness(t, wsHarnessOptions{})
	defer h.Close(t)

	conn, _, err := h.Dial("valid-alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

	snap, err := h.strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	wantActivity := &realtime.PresenceActivity{Type: "playing", Name: "Go", Privacy: "public"}

	// Pipeline sync.subscribe(initial_presence=afk) immediately followed by presence.set(dnd).
	sendWSCommand(t, conn, "cmd-sub-init0001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{
		"cursor":           snap.Cursor,
		"initial_presence": map[string]any{"status": "afk"},
	})
	sendWSCommand(t, conn, "cmd-pres-set0001", "presence.set", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{
		"status":   "dnd",
		"activity": wantActivity,
	})

	// Read until presence.set ok arrives.
	sawPresenceOK := false
	for !sawPresenceOK {
		f := readWSFrame(t, conn, 2*time.Second)
		if f.Op == "ok" && f.ID == "cmd-pres-set0001" && f.Name == "presence.set" {
			sawPresenceOK = true
		}
	}

	// Wait past runOnlineBatches's 1ms coalesce window and verify presence stayed dnd.
	time.Sleep(40 * time.Millisecond)
	got := h.state.Current().Presence(1)
	if got.Status != "dnd" || got.Activity == nil || *got.Activity != *wantActivity {
		t.Fatalf("presence after coalesce window = %+v, want dnd with %+v", got, wantActivity)
	}
}

// TestWebSocketCausalFIFOOrderingStateEventBeforeOK proves that Protocol v2's
// single ordered FIFO write lane writes state events emitted by WS commands
// (both presence.set and voice.*) strictly BEFORE their correlated op:"ok"
// replies, eliminating write-pump priority inversion.
func TestWebSocketCausalFIFOOrderingStateEventBeforeOK(t *testing.T) {
	t.Run("PresenceSet", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{})
		defer h.Close(t)

		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

		snap, err := h.strategy.CaptureSnapshot(1)
		if err != nil {
			t.Fatal(err)
		}
		sendWSCommand(t, conn, "cmd-sub-fifo0001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": snap.Cursor})
		if okFrame := readWSFrame(t, conn, 2*time.Second); okFrame.Op != "ok" {
			t.Fatalf("subscribe = %+v", okFrame)
		}
		// Drain the coalesced online presence.updated from OnSyncLive first.
		_ = readWSFrame(t, conn, 2*time.Second)

		for i, status := range []string{"dnd", "afk", "online"} {
			cmdID := fmt.Sprintf("cmd-pres-fifo%04d", i+1)
			sendWSCommand(t, conn, cmdID, "presence.set", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"status": status})

			first := readWSFrame(t, conn, 2*time.Second)
			second := readWSFrame(t, conn, 2*time.Second)
			if first.Op != "event" || first.Name != "presence.updated" || first.Meta == nil || first.Meta.CausationID == "" {
				t.Fatalf("iter %d: first frame = %+v, want presence.updated event strictly before ok", i, first)
			}
			if second.Op != "ok" || second.ID != cmdID || second.Name != "presence.set" || second.Meta == nil || second.Meta.CommandID != first.Meta.CausationID {
				t.Fatalf("iter %d: second frame = %+v, want presence.set ok with command_id=%s", i, second, first.Meta.CausationID)
			}
			var body realtime.SnapshotUserPresence
			if err := json.Unmarshal(first.Body, &body); err != nil || body.Presence.Status != status {
				t.Fatalf("iter %d: presence.updated body = %s, want status=%q", i, string(first.Body), status)
			}
		}
	})

	t.Run("VoiceStateSet", func(t *testing.T) {
		var h *wsTestHarness
		voiceHandler := &wsTestVoiceHandler{
			setVoiceState: func(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceStateSetRequest) (realtime.VoiceStateSetReply, error) {
				muted := req.SelfMuted != nil && *req.SelfMuted
				deafened := req.SelfDeafened != nil && *req.SelfDeafened
				if deafened {
					muted = true
				}
				completion, err := h.sequencer.Submit(ctx, realtime.PostCommitCommand{
					QueueBytes: 1,
					Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
						cand, err := h.state.BuildRuntimeCandidate()
						if err != nil {
							return realtime.CommandOutput{}, err
						}
						memberData, err := json.Marshal(realtime.SnapshotVoiceMembership{
							UserID:    "1",
							ChannelID: "20",
							JoinedAt:  1000,
							Muted:     muted,
							Deafened:  deafened,
						})
						if err != nil {
							return realtime.CommandOutput{}, err
						}
						if _, err := execution.Reserve(realtime.PublicationRequest{
							Candidate: cand,
							Events: []realtime.StateEventTemplate{{
								EventType: "channel.member.updated",
								Scope:     realtime.Scope{Type: "channel", ID: 20},
								Data:      memberData,
							}},
						}); err != nil {
							return realtime.CommandOutput{}, err
						}
						return realtime.CommandOutput{}, execution.MarkRuntimeReady()
					},
				})
				if err != nil {
					return realtime.VoiceStateSetReply{}, err
				}
				return realtime.VoiceStateSetReply{
					CommandID:    completion.CommandID,
					SelfMuted:    muted,
					SelfDeafened: deafened,
				}, nil
			},
		}
		h = newWSTestHarness(t, wsHarnessOptions{voice: voiceHandler})
		defer h.Close(t)

		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

		snap, err := h.strategy.CaptureSnapshot(1)
		if err != nil {
			t.Fatal(err)
		}
		sendWSCommand(t, conn, "cmd-sub-voice001", "sync.subscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{"cursor": snap.Cursor})
		if okFrame := readWSFrame(t, conn, 2*time.Second); okFrame.Op != "ok" {
			t.Fatalf("subscribe = %+v", okFrame)
		}
		// Drain initial online presence.updated.
		_ = readWSFrame(t, conn, 2*time.Second)

		for i := range 20 {
			muted := i%2 == 0
			cmdID := fmt.Sprintf("cmd-vstate-%05d", i+1)
			sendWSCommand(t, conn, cmdID, "voice.state.set", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{
				"self_muted": muted,
			})
			first := readWSFrame(t, conn, 2*time.Second)
			second := readWSFrame(t, conn, 2*time.Second)
			if first.Op != "event" || first.Name != "channel.member.updated" || first.Meta == nil || first.Meta.CausationID == "" {
				t.Fatalf("iter %d: first frame = %+v, want channel.member.updated strictly before ok", i, first)
			}
			if second.Op != "ok" || second.ID != cmdID || second.Name != "voice.state.set" || second.Meta == nil || second.Meta.CommandID != first.Meta.CausationID {
				t.Fatalf("iter %d: second frame = %+v, want voice.state.set ok with command_id=%s", i, second, first.Meta.CausationID)
			}
		}
	})
}

// TestWebSocketTooManyInflightReturnsErrorWithoutClosing4000 proves that
// sending >16 concurrent inflight commands returns op:"err" with code
// sync.too_many_inflight without closing the WebSocket (unlike duplicate active
// request IDs, which still close with 4000).
func TestWebSocketTooManyInflightReturnsErrorWithoutClosing4000(t *testing.T) {
	t.Run("Over16InflightReturnsSyncTooManyInflight", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{usePipe: true})
		defer h.Close(t)

		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()

		ready := readWSFrame(t, conn, 2*time.Second)
		if ready.Name != "connection.ready" {
			t.Fatalf("first frame = %+v, want connection.ready", ready)
		}

		// On an unbuffered net.Pipe(), stop reading so the write pump blocks on
		// reply #1 before slot.release() runs, pinning all 16 response slots.
		// Writing command #18 synchronously guarantees command #17 has finished
		// reserveWSCommand on the server read loop before we begin draining.
		const inflightCap = realtime.MaxWebSocketResponseItems
		for i := 1; i <= inflightCap+2; i++ {
			id := fmt.Sprintf("cmd-inflight-%04d", i)
			sendWSCommand(t, conn, id, "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{})
		}

		for i := 1; i <= inflightCap; i++ {
			wantID := fmt.Sprintf("cmd-inflight-%04d", i)
			reply := readWSFrame(t, conn, 2*time.Second)
			if reply.Op != "ok" || reply.ID != wantID || reply.Name != "sync.unsubscribe" {
				t.Fatalf("reply[%d] = %+v, want ok for %s", i, reply, wantID)
			}
		}

		// Command #17 MUST be op:"err" sync.too_many_inflight (command #18
		// acted as the synchronous pipe barrier ensuring #17 ran reserveWSCommand
		// while all 16 slots were pinned).
		reply17 := readWSFrame(t, conn, 2*time.Second)
		if reply17.ID != "cmd-inflight-0017" {
			t.Fatalf("overflow reply[17] id = %q, want cmd-inflight-0017", reply17.ID)
		}
		errBody := decodeWSErrorBody(t, reply17)
		if errBody.Code != api.CodeSyncTooManyInflight || !errBody.Retryable || errBody.RetryAfterMS <= 0 {
			t.Fatalf("overflow reply[17] errBody = %+v, want retryable %s", errBody, api.CodeSyncTooManyInflight)
		}

		// Drain barrier command #18 (may be sync.too_many_inflight or ok once slot #1 freed).
		reply18 := readWSFrame(t, conn, 2*time.Second)
		if reply18.ID != "cmd-inflight-0018" {
			t.Fatalf("barrier reply[18] id = %q, want cmd-inflight-0018", reply18.ID)
		}
		if reply18.Op == "err" {
			if body18 := decodeWSErrorBody(t, reply18); body18.Code != api.CodeSyncTooManyInflight {
				t.Fatalf("barrier reply[18] unexpected err = %+v", body18)
			}
		} else if reply18.Op != "ok" {
			t.Fatalf("barrier reply[18] = %+v, want ok or sync.too_many_inflight", reply18)
		}

		// Socket must still be open and healthy (NOT closed with 4000).
		sendWSCommand(t, conn, "cmd-after-over01", "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{})
		healthy := readWSFrame(t, conn, 2*time.Second)
		if healthy.Op != "ok" || healthy.ID != "cmd-after-over01" {
			t.Fatalf("post-overflow command = %+v, want ok (socket must stay open)", healthy)
		}
	})

	t.Run("DuplicateActiveIDStillCloses4000", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{usePipe: true})
		defer h.Close(t)

		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

		// Send the exact same request ID twice while unread (active in tracker).
		// Wait until the server read loop marks the connection closing (4000)
		// BEFORE draining the blocked pipe write of reply #1.
		sendWSCommand(t, conn, "cmd-dup-id-00001", "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{})
		sendWSCommand(t, conn, "cmd-dup-id-00001", "sync.unsubscribe", &realtime.WSFrameMeta{ServerID: testServerID}, map[string]any{})
		deadline := time.Now().Add(2 * time.Second)
		for h.coordinator.UserActiveCount(1) != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if h.coordinator.UserActiveCount(1) != 0 {
			t.Fatal("duplicate active ID did not transition connection to closing")
		}

		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			_, _, readErr := conn.ReadMessage()
			if readErr != nil {
				var wsClose *websocket.CloseError
				if !errors.As(readErr, &wsClose) || wsClose.Code != 4000 {
					t.Fatalf("duplicate active ID close err = %v, want WS close 4000", readErr)
				}
				return
			}
		}
	})
}

// TestWebSocketUpgradeRejectsExpiredTokenAndAuthUpdateFailureCloses4002
// verifies:
//   - WS upgrade rejects expired tokens with HTTP 401 auth.token_expired
//     (including the handler's own exp <= now guard inside the auth callback).
//   - Invalid or wrong-session auth.update sends op:"err" strictly BEFORE
//     closing the WebSocket with 4002.
//   - Expired auth.update sends op:"err" (auth.token_expired) then closes 4001.
//   - Valid auth.update returns op:"ok" with millisecond expiry fields.
func TestWebSocketUpgradeRejectsExpiredTokenAndAuthUpdateFailureCloses4002(t *testing.T) {
	t.Run("UpgradeRejectsExpiredTokenInCallbackAndDirect", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{})
		defer h.Close(t)

		h.auth.SetToken("expired-in-callback", wsTokenRecord{
			identity: realtime.WebSocketIdentity{
				UserID:          1,
				LoginSessionID:  11,
				DeviceID:        "desktop-1",
				AccessExpiresAt: time.Now().Add(-time.Second).UnixMilli(),
			},
		})
		h.auth.SetToken("expired-direct", wsTokenRecord{err: realtime.ErrWSTokenExpired})

		for _, token := range []string{"expired-in-callback", "expired-direct"} {
			conn, resp, err := h.Dial(token, nil)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("Dial(%s) succeeded, want 401 auth.token_expired", token)
			}
			if resp == nil || resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("Dial(%s) status = %v, want 401", token, resp)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var errEnv api.ErrorEnvelope
			if err := json.Unmarshal(body, &errEnv); err != nil {
				t.Fatalf("Dial(%s) non-JSON body %q: %v", token, string(body), err)
			}
			if errEnv.Code != api.CodeTokenExpired || errEnv.Retryable {
				t.Fatalf("Dial(%s) error envelope = %+v, want %s", token, errEnv, api.CodeTokenExpired)
			}
		}
		if h.coordinator.ActiveCount() != 0 {
			t.Fatalf("active connections after rejected upgrades = %d, want 0", h.coordinator.ActiveCount())
		}
	})

	t.Run("InvalidAndWrongSessionAuthUpdateSendsErrThenCloses4002", func(t *testing.T) {
		cases := []struct {
			name      string
			token     string
			wantCode  string
			wantClose int
		}{
			{
				name:      "InvalidToken",
				token:     "unknown-invalid-token",
				wantCode:  api.CodeUnauthorized,
				wantClose: 4002,
			},
			{
				name:      "WrongSessionToken",
				token:     "wrong-session-token",
				wantCode:  api.CodeUnauthorized,
				wantClose: 4002,
			},
			{
				name:      "ExpiredToken",
				token:     "expired-update-token",
				wantCode:  api.CodeTokenExpired,
				wantClose: 4001,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newWSTestHarness(t, wsHarnessOptions{})
				defer h.Close(t)

				h.auth.SetToken("wrong-session-token", wsTokenRecord{
					identity: realtime.WebSocketIdentity{
						UserID:          1,
						LoginSessionID:  999, // mismatch with connection's LoginSessionID 11
						DeviceID:        "other-device",
						AccessExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
					},
				})
				h.auth.SetToken("expired-update-token", wsTokenRecord{
					identity: realtime.WebSocketIdentity{
						UserID:          1,
						LoginSessionID:  11,
						DeviceID:        "desktop-1",
						AccessExpiresAt: time.Now().Add(-time.Second).UnixMilli(),
					},
				})

				conn, _, err := h.Dial("valid-alice", nil)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = conn.Close() }()
				_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

				const cmdID = "cmd-auth-upd0001"
				sendWSCommand(t, conn, cmdID, "auth.update", nil, map[string]any{"access_token": tc.token})

				// Frame 1 MUST be op:"err" matching the auth.update command.
				errFrame := readWSFrame(t, conn, 2*time.Second)
				if errFrame.ID != cmdID || errFrame.Name != "auth.update" {
					t.Fatalf("auth.update err frame = %+v", errFrame)
				}
				errBody := decodeWSErrorBody(t, errFrame)
				if errBody.Code != tc.wantCode || errBody.Retryable {
					t.Fatalf("auth.update err body = %+v, want code=%s", errBody, tc.wantCode)
				}

				// Frame 2 MUST be WebSocket close with tc.wantClose.
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				_, _, closeErr := conn.ReadMessage()
				var wsClose *websocket.CloseError
				if !errors.As(closeErr, &wsClose) || wsClose.Code != tc.wantClose {
					t.Fatalf("auth.update close err = %v, want WS close %d", closeErr, tc.wantClose)
				}
			})
		}
	})

	t.Run("ValidAuthUpdateRenewsLease", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{})
		defer h.Close(t)

		renewedAt := time.Now().Add(2 * time.Hour).UnixMilli()
		h.auth.SetToken("renewed-alice", wsTokenRecord{
			identity: realtime.WebSocketIdentity{
				UserID:          1,
				LoginSessionID:  11,
				DeviceID:        "desktop-1",
				AccessExpiresAt: renewedAt,
			},
		})
		conn, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		_ = readWSFrame(t, conn, 2*time.Second) // connection.ready

		sendWSCommand(t, conn, "cmd-auth-ok00001", "auth.update", nil, map[string]any{"access_token": "renewed-alice"})
		okFrame := readWSFrame(t, conn, 2*time.Second)
		if okFrame.Op != "ok" || okFrame.ID != "cmd-auth-ok00001" || okFrame.Name != "auth.update" {
			t.Fatalf("valid auth.update = %+v", okFrame)
		}
		var body struct {
			AccessExpiresInMS int64 `json:"access_expires_in_ms"`
			AccessExpiresAt   int64 `json:"access_expires_at"`
			ServerTime        int64 `json:"server_time"`
		}
		if err := json.Unmarshal(okFrame.Body, &body); err != nil {
			t.Fatal(err)
		}
		if body.AccessExpiresAt != renewedAt || body.AccessExpiresInMS <= 0 || body.ServerTime <= 0 {
			t.Fatalf("valid auth.update body = %+v", body)
		}
	})
}

// TestWebSocketCheckOriginRejectionReturnsJSON403ErrorEnvelope verifies that
// Origin rejections return a wrapped Protocol v2 JSON 403 ErrorEnvelope with
// code "auth.forbidden" instead of Gorilla's raw text/plain 403.
func TestWebSocketCheckOriginRejectionReturnsJSON403ErrorEnvelope(t *testing.T) {
	assertForbiddenJSON := func(t *testing.T, resp *http.Response, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("expected WebSocket upgrade rejection, got nil error")
		}
		if resp == nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %v, want 403", resp)
		}
		ct := resp.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &rawMap); err != nil {
			t.Fatalf("invalid JSON error body %q: %v", string(raw), err)
		}
		if _, hasDetails := rawMap["details"]; hasDetails {
			t.Fatalf("details must be omitted when absent: %s", string(raw))
		}
		var env api.ErrorEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		if env.Code != api.CodeForbidden || env.Retryable || env.Message == "" {
			t.Fatalf("error envelope = %+v, want code=%s retryable=false", env, api.CodeForbidden)
		}
	}

	t.Run("DefaultSameOriginAndNativeClients", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{})
		defer h.Close(t)

		// Cross-origin rejected with wrapped JSON 403 auth.forbidden.
		if conn, resp, err := h.Dial("valid-alice", http.Header{"Origin": []string{"https://evil.example"}}); err == nil {
			_ = conn.Close()
			t.Fatal("cross-origin upgrade succeeded")
		} else {
			assertForbiddenJSON(t, resp, err)
		}

		// Malformed origin rejected with wrapped JSON 403 auth.forbidden.
		if conn, resp, err := h.Dial("valid-alice", http.Header{"Origin": []string{"javascript:alert(1)"}}); err == nil {
			_ = conn.Close()
			t.Fatal("malformed origin upgrade succeeded")
		} else {
			assertForbiddenJSON(t, resp, err)
		}
		if h.coordinator.ActiveCount() != 0 {
			t.Fatalf("active connections after rejected origins = %d, want 0", h.coordinator.ActiveCount())
		}

		// Same-origin accepted.
		connSame, _, err := h.Dial("valid-alice", http.Header{"Origin": []string{h.httpSrv.URL}})
		if err != nil {
			t.Fatalf("same-origin Dial failed: %v", err)
		}
		_ = readWSFrame(t, connSame, 2*time.Second)
		_ = connSame.Close()

		// Missing Origin (native desktop/mobile client) accepted.
		connNative, _, err := h.Dial("valid-alice", nil)
		if err != nil {
			t.Fatalf("native Dial without Origin failed: %v", err)
		}
		_ = readWSFrame(t, connNative, 2*time.Second)
		_ = connNative.Close()
	})

	t.Run("ExplicitAllowedOriginsList", func(t *testing.T) {
		h := newWSTestHarness(t, wsHarnessOptions{
			wsOpts: realtime.WebSocketOptions{AllowedOrigins: []string{"https://app.zephyrvox.test"}},
		})
		defer h.Close(t)

		if conn, resp, err := h.Dial("valid-alice", http.Header{"Origin": []string{"https://other.example"}}); err == nil {
			_ = conn.Close()
			t.Fatal("disallowed origin upgrade succeeded")
		} else {
			assertForbiddenJSON(t, resp, err)
		}

		connAllowed, _, err := h.Dial("valid-alice", http.Header{"Origin": []string{"https://APP.ZephyrVox.test"}})
		if err != nil {
			t.Fatalf("allowed origin Dial failed: %v", err)
		}
		_ = readWSFrame(t, connAllowed, 2*time.Second)
		_ = connAllowed.Close()
	})
}
