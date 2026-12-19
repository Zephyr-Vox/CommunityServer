package server_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"zephyr.vox/server/ce/internal/config"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/server"
)

// liveRun owns one real HTTP/WS/UDP application process for an integration
// test. The cleanup is idempotent so a test can assert the shutdown result
// explicitly without making t.Cleanup wait on the already-consumed Run.
type liveRun struct {
	app            *server.App
	cfg            *config.App
	baseURL        string
	serverID       string
	client         *http.Client
	activationCode string
	stop           func() error
}

func (r *liveRun) serverPath(suffix string) string {
	return "/api/v2/servers/" + r.serverID + suffix
}

type liveUser struct {
	id           int64
	token        string
	refreshToken string
}

type liveVoiceSession struct {
	id        [16]byte
	idHex     string
	encrypted bool
	endpoint  realtime.VoiceEndpoint
}

type liveEnvelope[T any] struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	Data      T      `json:"data"`
}

// liveWSFrame decodes the Protocol v2 5-key WebSocket envelope.
type liveWSFrame struct {
	Op   string                `json:"op"`
	ID   string                `json:"id,omitempty"`
	Name string                `json:"name"`
	Meta *realtime.WSFrameMeta `json:"meta,omitempty"`
	Body json.RawMessage       `json:"body,omitempty"`
}

// startLiveRun starts the assembled application with real TCP and UDP
// listeners. TLS is intentionally off here so the test exercises the
// plaintext voice branch without introducing certificate trust into the data
// path; encrypted negotiation remains covered by channel/protocol tests.
func startLiveRun(t *testing.T) *liveRun {
	t.Helper()
	return startLiveRunInDir(t, t.TempDir(), true)
}

// freeUDPPort reserves and releases one local UDP port for a real server
// listener. The test suite is serial by default, and the subsequent bind is
// guarded by the server startup fail-fast check.
func freeUDPPort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

// liveRequest sends one HTTP request to the real application listener and
// returns the complete response body for envelope or empty-body assertions.
func liveRequest(t *testing.T, run *liveRun, method, path, token, idempotencyKey, body string, extra http.Header) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, run.baseURL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	for key, values := range extra {
		for index, value := range values {
			if index == 0 {
				req.Header.Set(key, value)
			} else {
				req.Header.Add(key, value)
			}
		}
	}
	resp, err := run.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	responseBody, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, responseBody
}

// liveData decodes a successful API envelope and fails with the server body
// when a real integration request unexpectedly returns a business error.
func liveData[T any](t *testing.T, body []byte) T {
	t.Helper()
	var envelope liveEnvelope[T]
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode API envelope %q: %v", body, err)
	}
	if envelope.Code != "ok" {
		t.Fatalf("API envelope = %+v", envelope)
	}
	return envelope.Data
}

// bootstrapLiveUsers activates the first owner and registers a normal member
// via 1-RTT Protocol v2 endpoints, returning both live identities.
func bootstrapLiveUsers(t *testing.T, run *liveRun) (liveUser, liveUser) {
	t.Helper()
	status, _, body := liveRequest(t, run, http.MethodPost, "/api/v2/admin/activate/local", "", "live-activate-0001", `{"code":"`+run.activationCode+`","username":"boss","password":"secret123","device_id":"live-owner-device"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("activate status = %d, body = %s", status, body)
	}
	ownerData := liveData[liveLoginData](t, body)
	if ownerData.AccessToken == "" || ownerData.User.ID <= 0 {
		t.Fatalf("activate owner data = %+v", ownerData)
	}

	status, _, body = liveRequest(t, run, http.MethodPost, "/api/v2/auth/local/register", "", "live-register-0001", `{"username":"member","password":"secret123","device_id":"live-member-device"}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", status, body)
	}
	memberData := liveData[liveLoginData](t, body)
	if memberData.AccessToken == "" || memberData.User.ID <= 0 {
		t.Fatalf("register member data = %+v", memberData)
	}
	return liveUser{id: ownerData.User.ID, token: ownerData.AccessToken, refreshToken: ownerData.RefreshToken},
		liveUser{id: memberData.User.ID, token: memberData.AccessToken, refreshToken: memberData.RefreshToken}
}

// liveLogin signs in one user through the real listener and returns its
// snowflake identity plus bearer and refresh tokens.
func liveLogin(t *testing.T, run *liveRun, username, password, deviceID string) liveUser {
	t.Helper()
	status, _, body := liveRequest(t, run, http.MethodPost, "/api/v2/auth/local/login", "", "", fmt.Sprintf(`{"username":%q,"password":%q,"device_id":%q}`, username, password, deviceID), nil)
	if status != http.StatusOK {
		t.Fatalf("login %s status = %d, body = %s", username, status, body)
	}
	data := liveData[liveLoginData](t, body)
	if data.AccessToken == "" || data.User.ID <= 0 {
		t.Fatalf("login %s data = %+v", username, data)
	}
	return liveUser{id: data.User.ID, token: data.AccessToken, refreshToken: data.RefreshToken}
}

type liveLoginData struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	User         struct {
		ID int64 `json:"id,string"`
	} `json:"user"`
}

// createLiveVoiceChannel creates one public voice channel using the same
// sequenced HTTP mutation path used by production clients.
func createLiveVoiceChannel(t *testing.T, run *liveRun, owner liveUser) string {
	t.Helper()
	status, _, body := liveRequest(t, run, http.MethodPost, run.serverPath("/channels"), owner.token, fmt.Sprintf("live-channel-%016d", testCommandKeyCounter.Add(1)), `{"name":"live-voice","mode":"voice","temporary":false,"visibility":"public","capacity":2,"position":1,"pinned":false}`, nil)
	if status != http.StatusCreated {
		t.Fatalf("create channel status = %d, body = %s", status, body)
	}
	data := liveData[struct {
		ID string `json:"id"`
	}](t, body)
	if data.ID == "" {
		t.Fatalf("created channel has empty ID: %s", body)
	}
	return data.ID
}

// snapshotCursor captures a replacement snapshot cursor before the next
// mutation. The subsequent WebSocket sync.subscribe must replay every event after it.
func snapshotCursor(t *testing.T, run *liveRun, user liveUser) string {
	t.Helper()
	status, _, body := liveRequest(t, run, http.MethodGet, run.serverPath("/snapshot"), user.token, "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("snapshot status = %d, body = %s", status, body)
	}
	data := liveData[struct {
		Cursor string `json:"cursor"`
	}](t, body)
	if data.Cursor == "" {
		t.Fatalf("snapshot cursor is empty: %s", body)
	}
	return data.Cursor
}

// openLiveWS upgrades one real Protocol v2 control connection and returns the
// server-assigned control ID.
func openLiveWS(t *testing.T, run *liveRun, user liveUser) (*websocket.Conn, string) {
	return openLiveWSWithReplaces(t, run, user, "")
}

// openLiveWSWithReplaces upgrades one control connection, optionally declaring
// a previous control_connection_id being replaced on the same login session.
func openLiveWSWithReplaces(t *testing.T, run *liveRun, user liveUser, replaces string) (*websocket.Conn, string) {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(run.baseURL, "http") + "/api/v2/ws"
	if replaces != "" {
		wsURL += "?replaces=" + replaces
	}
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + user.token}})
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		t.Fatal(err)
	}
	frame, err := readLiveWSFrame(conn, 3*time.Second)
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if frame.Op != "event" || frame.Name != "connection.ready" {
		conn.Close()
		t.Fatalf("first WS frame = %+v, want event connection.ready", frame)
	}
	var ready struct {
		ControlConnectionID string `json:"control_connection_id"`
	}
	if err := json.Unmarshal(frame.Body, &ready); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	if len(ready.ControlConnectionID) != 32 {
		conn.Close()
		t.Fatalf("connection.ready = %+v", ready)
	}
	return conn, ready.ControlConnectionID
}

// readLiveWSFrame reads one text frame with a bounded deadline, keeping all
// socket reads in the test on one goroutine at a time like the production
// read pump contract.
func readLiveWSFrame(conn *websocket.Conn, timeout time.Duration) (liveWSFrame, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return liveWSFrame{}, err
	}
	messageType, payload, err := conn.ReadMessage()
	if err != nil {
		return liveWSFrame{}, err
	}
	if messageType != websocket.TextMessage {
		return liveWSFrame{}, fmt.Errorf("unexpected websocket message type %d", messageType)
	}
	var frame liveWSFrame
	if err := json.Unmarshal(payload, &frame); err != nil {
		return liveWSFrame{}, err
	}
	return frame, nil
}

// syncLiveWS performs the Protocol v2 sync.subscribe handshake and returns all
// event names observed in sync.replay frames during that handoff.
func syncLiveWS(t *testing.T, run *liveRun, conn *websocket.Conn, cursor string) []string {
	t.Helper()
	return syncLiveWSWithOpts(t, run, conn, fmt.Sprintf("live-sync-sub-%08d", testCommandKeyCounter.Add(1)), cursor, "")
}

// syncLiveWSWithOpts performs a Protocol v2 sync.subscribe handshake with an
// explicit command id and optional initial_presence.
func syncLiveWSWithOpts(t *testing.T, run *liveRun, conn *websocket.Conn, cmdID, cursor, initialPresence string) []string {
	t.Helper()
	body := map[string]any{
		"cursor": cursor,
	}
	if initialPresence != "" {
		body["initial_presence"] = map[string]any{"status": initialPresence}
	}
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   cmdID,
		"name": "sync.subscribe",
		"meta": map[string]any{"server_id": run.serverID},
		"body": body,
	}); err != nil {
		t.Fatal(err)
	}
	eventNames := make([]string, 0)
	for {
		frame, err := readLiveWSFrame(conn, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "event" && frame.Name == "sync.replay" {
			var replay struct {
				Events []realtime.ReplayEventItem `json:"events"`
			}
			if err := json.Unmarshal(frame.Body, &replay); err != nil {
				t.Fatal(err)
			}
			for _, ev := range replay.Events {
				eventNames = append(eventNames, ev.Name)
			}
			continue
		}
		if frame.Op == "ok" && frame.ID == cmdID && frame.Name == "sync.subscribe" {
			if frame.Meta == nil || frame.Meta.Cursor == "" || frame.Meta.StreamEpoch == "" || frame.Meta.ServerID != run.serverID {
				t.Fatalf("sync.subscribe ok missing meta fields: %+v", frame.Meta)
			}
			return eventNames
		}
		if frame.Op == "err" && frame.ID == cmdID {
			t.Fatalf("unexpected sync.subscribe error: %s", frame.Body)
		}
		if frame.Op == "event" && frame.Name == "sync.required" {
			t.Fatalf("unexpected sync.required during subscribe: %s", frame.Body)
		}
	}
}

// waitLiveEvent waits through unrelated ordered state events until one exact
// event name is observed on a live control connection.
func waitLiveEvent(t *testing.T, conn *websocket.Conn, want string) liveWSFrame {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "event" && frame.Name == want {
			return frame
		}
		if frame.Op == "event" && frame.Name == "sync.replay" {
			var replay struct {
				Events []realtime.ReplayEventItem `json:"events"`
			}
			if err := json.Unmarshal(frame.Body, &replay); err != nil {
				t.Fatal(err)
			}
			for _, event := range replay.Events {
				if event.Name == want {
					return liveWSFrame{Op: "event", Name: event.Name, Meta: &event.Meta, Body: event.Body}
				}
			}
		}
	}
	t.Fatalf("did not receive websocket event %q", want)
	return liveWSFrame{}
}

// joinLiveVoice performs a Protocol v2 WS voice.join command on the live
// control connection and returns the negotiated UDP session tuple.
func joinLiveVoice(t *testing.T, run *liveRun, conn *websocket.Conn, channelID, cmdID string) liveVoiceSession {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   cmdID,
		"name": "voice.join",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{
			"channel_id": channelID,
			"force_new":  false,
		},
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "err" && frame.ID == cmdID {
			t.Fatalf("voice.join %s failed: %s", cmdID, frame.Body)
		}
		if frame.Op != "ok" || frame.ID != cmdID {
			continue
		}
		var ack struct {
			Action         string                 `json:"action"`
			VoiceSessionID string                 `json:"voice_session_id"`
			Endpoint       realtime.VoiceEndpoint `json:"endpoint"`
			Encrypted      bool                   `json:"encrypted"`
			MaxPayload     int                    `json:"max_payload"`
		}
		if err := json.Unmarshal(frame.Body, &ack); err != nil {
			t.Fatal(err)
		}
		if frame.Name != "voice.join" || len(ack.VoiceSessionID) != 32 || ack.MaxPayload <= 0 || ack.Endpoint.Host == "" || ack.Endpoint.Port == 0 {
			t.Fatalf("voice.join ack = %+v (raw=%s)", ack, frame.Body)
		}
		var sessionID [16]byte
		decoded, err := hex.DecodeString(ack.VoiceSessionID)
		if err != nil || len(decoded) != len(sessionID) {
			t.Fatalf("join session ID %q: %v", ack.VoiceSessionID, err)
		}
		copy(sessionID[:], decoded)
		return liveVoiceSession{id: sessionID, idHex: ack.VoiceSessionID, encrypted: ack.Encrypted, endpoint: ack.Endpoint}
	}
	t.Fatalf("timed out waiting for voice.join %s ack", cmdID)
	return liveVoiceSession{}
}

// leaveLiveVoice performs a Protocol v2 WS voice.leave command on the live
// control connection and waits for op:"ok".
func leaveLiveVoice(t *testing.T, run *liveRun, conn *websocket.Conn, sessionIDHex, cmdID string) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   cmdID,
		"name": "voice.leave",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{
			"voice_session_id": sessionIDHex,
		},
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "err" && frame.ID == cmdID {
			t.Fatalf("voice.leave %s failed: %s", cmdID, frame.Body)
		}
		if frame.Op == "ok" && frame.ID == cmdID {
			return
		}
	}
	t.Fatalf("timed out waiting for voice.leave %s ack", cmdID)
}

// openVoiceClient creates one real UDP peer for the process-wide voice port.
func openVoiceClient(t *testing.T, run *liveRun) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: run.cfg.Server.VoicePort})
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func testMediaHeader(seq uint16) protocol.MediaHeader {
	return protocol.MediaHeader{
		StreamType:  1,
		CodecID:     protocol.CodecIDOpus,
		PtimeMS:     20,
		MediaFlags:  0,
		StreamEpoch: 1,
		ChannelSeq:  seq,
	}
}

// sendVoiceHeartbeat completes the ZVX2 UDP PING -> PATH_CHALLENGE(purpose=0)
// -> PATH_RESPONSE -> PATH_CONFIRMED handshake so the server validates the
// peer address before relaying audio.
func sendVoiceHeartbeat(t *testing.T, conn *net.UDPConn, session liveVoiceSession) {
	t.Helper()
	pingPayload := make([]byte, protocol.PingPayloadSize)
	packet, err := protocol.EncodeControlPacket(session.id, 1, session.encrypted, nil, protocol.ControlOpPing, pingPayload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, protocol.MaxPacketSize+1)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read PATH_CHALLENGE: %v", err)
	}
	gotID, _, challenge, ok := protocol.DecodeS2CPacket(buf[:n], session.encrypted, nil)
	if !ok || gotID != session.id || !challenge.Control || challenge.ControlOp != protocol.ControlOpPathChallenge || len(challenge.Payload) != protocol.PathChallengePayloadSize || protocol.PathChallengePurpose(challenge.Payload[protocol.PathTokenSize]) != protocol.PathPurposeValidate {
		t.Fatalf("unexpected PATH_CHALLENGE: ok=%v pkt=%+v", ok, challenge)
	}
	response, err := protocol.EncodeControlPacket(session.id, 2, session.encrypted, nil, protocol.ControlOpPathResponse, challenge.Payload[:protocol.PathTokenSize])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(response); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf)
	if err != nil {
		t.Fatalf("read PATH_CONFIRMED: %v", err)
	}
	gotID, _, confirmed, ok := protocol.DecodeS2CPacket(buf[:n], session.encrypted, nil)
	if !ok || gotID != session.id || !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed {
		t.Fatalf("unexpected PATH_CONFIRMED: ok=%v pkt=%+v", ok, confirmed)
	}
}

// waitForRelayedAudio retries one source frame over a bounded interval until
// the destination peer decodes the expected ZVX2 s2c packet. Sequence numbers
// stay strictly increasing even when the first packets race UDP scheduling.
func waitForRelayedAudio(t *testing.T, source, destination *net.UDPConn, sourceSession, destinationSession liveVoiceSession, sourceUserID int64, payload []byte, nextTransportSeq *uint64) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	hdr := testMediaHeader(1)
	buffer := make([]byte, protocol.MaxPacketSize+1)
	for time.Now().Before(deadline) {
		transportSeq := *nextTransportSeq
		*nextTransportSeq = transportSeq + 1
		packet, err := protocol.EncodeC2SMediaPacket(sourceSession.id, transportSeq, sourceSession.encrypted, nil, hdr, payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.Write(packet); err != nil {
			t.Fatal(err)
		}
		readDeadline := time.Now().Add(100 * time.Millisecond)
		if readDeadline.After(deadline) {
			readDeadline = deadline
		}
		if err := destination.SetReadDeadline(readDeadline); err != nil {
			t.Fatal(err)
		}
		n, err := destination.Read(buffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				continue
			}
			t.Fatal(err)
		}
		gotID, _, got, ok := protocol.DecodeS2CPacket(buffer[:n], destinationSession.encrypted, nil)
		if ok && !got.Control && gotID == destinationSession.id && got.Media == hdr && got.SpeakerID == sourceUserID && bytes.Equal(got.Payload, payload) {
			return
		}
	}
	t.Fatalf("no relayed audio for source session %s", sourceSession.idHex)
}

// drainUDP removes retries already queued by the relay before a teardown
// assertion. It deliberately treats a read deadline as the normal result.
func drainUDP(t *testing.T, conn *net.UDPConn) {
	t.Helper()
	deadline := time.Now().Add(100 * time.Millisecond)
	buffer := make([]byte, protocol.MaxPacketSize+1)
	for {
		if err := conn.SetReadDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(buffer); err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return
			}
			t.Fatal(err)
		}
	}
}

// expectNoUDPFrame verifies that a revoked or voluntarily left session no
// longer receives source media on its old UDP peer.
func expectNoUDPFrame(t *testing.T, conn *net.UDPConn, timeout time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, protocol.MaxPacketSize+1)
	if _, err := conn.Read(buffer); err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return
		}
		t.Fatal(err)
	}
	t.Fatalf("unexpected UDP frame after teardown")
}

// TestFinalIntegrationVoiceSnapshotReplayRelayLeaveAndRevoke covers the
// production process boundary: HTTP snapshot, WS replay and control identity,
// WS voice activation, real ZVX2 UDP relay fanout, voluntary leave, and channel
// visibility revocation triggering live in-place resync + stopping a stale
// source session.
func TestFinalIntegrationVoiceSnapshotReplayRelayLeaveAndRevoke(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)

	ownerCursor := snapshotCursor(t, run, owner)
	memberCursor := snapshotCursor(t, run, member)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)

	ownerSession := joinLiveVoice(t, run, ownerWS, channelID, "live-owner-join-0001")
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	memberReplay := syncLiveWS(t, run, memberWS, memberCursor)
	if !containsString(memberReplay, "channel.member.joined") {
		t.Fatalf("member replay = %v, want owner channel.member.joined", memberReplay)
	}
	memberSession := joinLiveVoice(t, run, memberWS, channelID, "live-member-join-0001")

	ownerUDP := openVoiceClient(t, run)
	defer ownerUDP.Close()
	memberUDP := openVoiceClient(t, run)
	defer memberUDP.Close()
	sendVoiceHeartbeat(t, ownerUDP, ownerSession)
	sendVoiceHeartbeat(t, memberUDP, memberSession)
	ownerNextSeq := uint64(3)
	memberNextSeq := uint64(3)
	waitForRelayedAudio(t, ownerUDP, memberUDP, ownerSession, memberSession, owner.id, []byte("owner-audio"), &ownerNextSeq)
	drainUDP(t, memberUDP)

	leaveLiveVoice(t, run, memberWS, memberSession.idHex, "live-member-leave-0001")
	waitLiveEvent(t, ownerWS, "channel.member.left")
	for index := 0; index < 3; index++ {
		packet, err := protocol.EncodeC2SMediaPacket(ownerSession.id, ownerNextSeq, false, nil, testMediaHeader(uint16(index+2)), []byte("after-leave"))
		if err != nil {
			t.Fatal(err)
		}
		ownerNextSeq++
		if _, err := ownerUDP.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	expectNoUDPFrame(t, memberUDP, 250*time.Millisecond)

	// Rejoin on the still-live member WS so the same process test exercises both
	// voluntary leave and a later access-loss revoke with a real recipient.
	memberSession = joinLiveVoice(t, run, memberWS, channelID, "live-member-join-0002")
	memberNextSeq = 3
	sendVoiceHeartbeat(t, memberUDP, memberSession)
	drainUDP(t, ownerUDP)
	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("member-audio"), &memberNextSeq)
	drainUDP(t, ownerUDP)

	status, headers, body := liveRequest(t, run, http.MethodGet, run.serverPath("/channels/"+channelID), owner.token, "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("get channel status = %d, body = %s", status, body)
	}
	etag := headers.Get("ETag")
	if etag == "" {
		t.Fatal("get channel did not return ETag")
	}
	extra := make(http.Header)
	extra.Set("If-Match", etag)
	status, _, body = liveRequest(t, run, http.MethodPatch, run.serverPath("/channels/"+channelID), owner.token, "live-channel-private-0001", `{"visibility":"private"}`, extra)
	if status != http.StatusOK {
		t.Fatalf("make channel private status = %d, body = %s", status, body)
	}
	// Protocol v2 downgrades memberWS in-place via event sync.required(visibility_changed)
	// while immediately revoking member's UDP session.
	deadline := time.Now().Add(3 * time.Second)
	sawResync := false
	for time.Now().Before(deadline) && !sawResync {
		frame, err := readLiveWSFrame(memberWS, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "event" && frame.Name == "sync.required" {
			var req struct {
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(frame.Body, &req); err != nil {
				t.Fatal(err)
			}
			if req.Reason != "visibility_changed" {
				t.Fatalf("sync.required reason = %q, want visibility_changed", req.Reason)
			}
			sawResync = true
		}
	}
	if !sawResync {
		t.Fatal("memberWS did not receive sync.required(visibility_changed)")
	}
	// Complete live in-place resync on the same WebSocket connection and confirm
	// member's voice authority is cleared in the new snapshot.
	status, _, snapBody := liveRequest(t, run, http.MethodGet, run.serverPath("/snapshot"), member.token, "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("member resync snapshot status = %d, body = %s", status, snapBody)
	}
	snap := liveData[struct {
		Cursor string `json:"cursor"`
		State  struct {
			Self struct {
				VoiceAuthority json.RawMessage `json:"voice_authority"`
			} `json:"self"`
		} `json:"state"`
	}](t, snapBody)
	if string(snap.State.Self.VoiceAuthority) != "null" && len(snap.State.Self.VoiceAuthority) != 0 {
		t.Fatalf("member voice_authority after private channel revoke = %s, want null", snap.State.Self.VoiceAuthority)
	}
	syncLiveWSWithOpts(t, run, memberWS, "live-resync-sub-0002", snap.Cursor, "")

	for index := 0; index < 3; index++ {
		packet, err := protocol.EncodeC2SMediaPacket(memberSession.id, memberNextSeq, false, nil, testMediaHeader(uint16(index+10)), []byte("after-revoke"))
		if err != nil {
			t.Fatal(err)
		}
		memberNextSeq++
		if _, err := memberUDP.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	expectNoUDPFrame(t, ownerUDP, 250*time.Millisecond)
}

// containsString reports whether one replay batch includes an exact event
// name without coupling the test to unrelated presence events.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// TestFinalIntegrationShutdownClosesActiveWebSocketAndUDP verifies the
// process lifecycle boundary with an authenticated control socket and an
// active UDP voice session, then confirms the UDP port is reusable and WS
// receives RFC 6455 close code 1001 Going Away.
func TestFinalIntegrationShutdownClosesActiveWebSocketAndUDP(t *testing.T) {
	run := startLiveRun(t)
	owner, _ := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)
	cursor := snapshotCursor(t, run, owner)
	conn, _ := openLiveWS(t, run, owner)
	defer conn.Close()
	syncLiveWS(t, run, conn, cursor)
	session := joinLiveVoice(t, run, conn, channelID, "live-shutdown-join-0001")
	udp := openVoiceClient(t, run)
	defer udp.Close()
	sendVoiceHeartbeat(t, udp, session)

	readDone := make(chan error, 1)
	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				readDone <- err
				return
			}
		}
	}()
	if err := run.stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("active websocket read returned without a close/error")
		}
		if closeErr, ok := errors.AsType[*websocket.CloseError](err); ok && closeErr.Code != websocket.CloseGoingAway {
			t.Fatalf("shutdown close code = %d, want 1001", closeErr.Code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("active websocket remained open after Run shutdown")
	}

	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: run.cfg.Server.VoicePort})
	if err != nil {
		t.Fatalf("UDP port %d remained bound after shutdown: %v", run.cfg.Server.VoicePort, err)
	}
	probe.Close()
}
