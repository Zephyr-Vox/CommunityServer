package server_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"zephyr.vox/server/ce/internal/protocol"
)

// TestProtocolV2ColdStartInvisibleHasNoOnlineLeak verifies that sending
// initial_presence="invisible" in sync.subscribe never broadcasts an
// intermediate "online" presence update to other connected users.
func TestProtocolV2ColdStartInvisibleHasNoOnlineLeak(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)

	// Drain owner's own online event before member connects.
	waitLiveEvent(t, ownerWS, "presence.updated")

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWSWithOpts(t, run, memberWS, "v2-invis-sub-0001", memberCursor, "invisible")

	// Owner should not observe an "online" presence event for member.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(ownerWS, time.Until(deadline))
		if err != nil {
			break
		}
		if frame.Op != "event" || frame.Name != "presence.updated" {
			continue
		}
		var ev struct {
			ID       string `json:"id"`
			Presence struct {
				Status string `json:"status"`
			} `json:"presence"`
		}
		if err := json.Unmarshal(frame.Body, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.ID == fmt.Sprint(member.id) && ev.Presence.Status != "offline" {
			t.Fatalf("invisible cold start leaked presence %q to owner", ev.Presence.Status)
		}
	}
}

// TestProtocolV2WSReconnectReplacesAndVoiceAttachZeroAudioDrop verifies that
// an abrupt WS drop leaves UDP voice detached and relaying audio seamlessly
// while the client reconnects with ?replaces=<old_control_id> and reclaims the
// same voice session via WS voice.attach with optional self_muted reconciliation.
func TestProtocolV2WSReconnectReplacesAndVoiceAttachZeroAudioDrop(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)
	ownerSession := joinLiveVoice(t, run, ownerWS, channelID, "v2-owner-join-0001")

	memberCursor := snapshotCursor(t, run, member)
	memberWS1, memberControlID1 := openLiveWS(t, run, member)
	syncLiveWS(t, run, memberWS1, memberCursor)
	memberSession := joinLiveVoice(t, run, memberWS1, channelID, "v2-member-join-0001")

	ownerUDP := openVoiceClient(t, run)
	defer ownerUDP.Close()
	memberUDP := openVoiceClient(t, run)
	defer memberUDP.Close()
	sendVoiceHeartbeat(t, ownerUDP, ownerSession)
	sendVoiceHeartbeat(t, memberUDP, memberSession)
	ownerNextSeq := uint64(3)
	memberNextSeq := uint64(3)
	waitForRelayedAudio(t, ownerUDP, memberUDP, ownerSession, memberSession, owner.id, []byte("before-ws-drop"), &ownerNextSeq)
	drainUDP(t, memberUDP)

	// Simulate an abrupt TCP/WS drop (no 1000 Close frame) — voice transitions
	// to detached and MUST continue relaying audio.
	_ = memberWS1.UnderlyingConn().Close()
	time.Sleep(80 * time.Millisecond)

	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("during-detached"), &memberNextSeq)
	drainUDP(t, ownerUDP)

	// Reconnect immediately using ?replaces=<old_control_id> and reclaim the
	// detached voice session via voice.attach with state reconciliation.
	memberSnapCursor := snapshotCursor(t, run, member)
	memberWS2, memberControlID2 := openLiveWSWithReplaces(t, run, member, memberControlID1)
	defer memberWS2.Close()
	if memberControlID2 == memberControlID1 {
		t.Fatalf("new WS reused old control_connection_id %s", memberControlID1)
	}
	syncLiveWS(t, run, memberWS2, memberSnapCursor)

	const attachID = "v2-member-attach-01"
	if err := memberWS2.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   attachID,
		"name": "voice.attach",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{
			"voice_session_id": memberSession.idHex,
			"self_muted":       false,
			"self_deafened":    true,
		},
	}); err != nil {
		t.Fatal(err)
	}
	attached := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !attached {
		frame, err := readLiveWSFrame(memberWS2, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "err" && frame.ID == attachID {
			t.Fatalf("voice.attach failed: %s", frame.Body)
		}
		if frame.Op == "ok" && frame.ID == attachID {
			var ack struct {
				VoiceSessionID string `json:"voice_session_id"`
				Endpoint       struct {
					Host string `json:"host"`
					Port int    `json:"port"`
				} `json:"endpoint"`
				SelfMuted    bool `json:"self_muted"`
				SelfDeafened bool `json:"self_deafened"`
			}
			if err := json.Unmarshal(frame.Body, &ack); err != nil {
				t.Fatal(err)
			}
			if frame.Name != "voice.attach" || ack.VoiceSessionID != memberSession.idHex || ack.Endpoint.Host == "" || ack.Endpoint.Port == 0 || !ack.SelfMuted || !ack.SelfDeafened {
				t.Fatalf("voice.attach ack = %+v (raw=%s), want self_deafened=true forcing self_muted=true", ack, frame.Body)
			}
			attached = true
		}
	}
	if !attached {
		t.Fatal("timed out waiting for voice.attach ok")
	}

	// Audio continues uninterrupted on the same UDP socket and session tuple.
	waitForRelayedAudio(t, ownerUDP, memberUDP, ownerSession, memberSession, owner.id, []byte("after-attach"), &ownerNextSeq)

	// Clean normal WS close (1000) immediately revokes voice without grace.
	_ = memberWS2.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(time.Second))
	waitLiveEvent(t, ownerWS, "channel.member.left")
}

// TestProtocolV2CrashSafeRefreshGraceAcrossServerRestartAndReuseRevokesLiveWS
// verifies that SQLite-persisted refresh grace survives a full server restart
// when retrying with the exact same Idempotency-Key, whereas presenting the
// rotated token with a different key triggers 401 auth.refresh_reused and
// terminates live WS connections with sys auth.revoked(refresh_reused) + 4002.
func TestProtocolV2CrashSafeRefreshGraceAcrossServerRestartAndReuseRevokesLiveWS(t *testing.T) {
	dir := t.TempDir()
	run1 := startLiveRunInDir(t, dir, true)
	_, member := bootstrapLiveUsers(t, run1)

	refreshReq := fmt.Sprintf(`{"refresh_token":%q}`, member.refreshToken)
	status1, _, body1 := liveRequest(t, run1, http.MethodPost, "/api/v2/auth/refresh", "", "v2-refresh-idem-0001", refreshReq, nil)
	if status1 != http.StatusOK {
		t.Fatalf("first refresh status = %d, body = %s", status1, body1)
	}
	r1 := liveData[struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}](t, body1)
	if r1.RefreshToken == "" || r1.RefreshToken == member.refreshToken {
		t.Fatalf("first refresh did not rotate token: %+v", r1)
	}

	// Stop and restart the server against the same SQLite database!
	if err := run1.stop(); err != nil {
		t.Fatalf("stop first server: %v", err)
	}
	run2 := startLiveRunInDir(t, dir, false)

	// Same old refresh_token + same Idempotency-Key within 30s SQLite grace
	// succeeds across server restart and issues fresh tokens.
	status2, _, body2 := liveRequest(t, run2, http.MethodPost, "/api/v2/auth/refresh", "", "v2-refresh-idem-0001", refreshReq, nil)
	if status2 != http.StatusOK {
		t.Fatalf("post-restart grace replay refresh status = %d, body = %s", status2, body2)
	}
	r2 := liveData[struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}](t, body2)
	if r2.AccessToken == "" || r2.RefreshToken == "" || r2.RefreshToken == member.refreshToken {
		t.Fatalf("post-restart grace replay returned invalid tokens: %+v", r2)
	}

	// Open a live WS using the post-grace access token.
	user := liveUser{id: member.id, token: r2.AccessToken}
	cursor := snapshotCursor(t, run2, user)
	ws, _ := openLiveWS(t, run2, user)
	defer ws.Close()
	syncLiveWS(t, run2, ws, cursor)

	// Same old refresh_token + DIFFERENT Idempotency-Key -> theft detected!
	status3, _, body3 := liveRequest(t, run2, http.MethodPost, "/api/v2/auth/refresh", "", "v2-refresh-thief-002", refreshReq, nil)
	if status3 != http.StatusUnauthorized {
		t.Fatalf("reused refresh status = %d, want 401, body = %s", status3, body3)
	}
	var errEnv struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body3, &errEnv); err != nil || errEnv.Code != "auth.refresh_reused" {
		t.Fatalf("reused refresh envelope = %s", body3)
	}

	// Active WS connection must receive sys auth.revoked(refresh_reused) and close 4002.
	sawRevoked := false
	sawClose4002 := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !sawClose4002 {
		frame, err := readLiveWSFrame(ws, time.Until(deadline))
		if err != nil {
			if closeErr, ok := errors.AsType[*websocket.CloseError](err); ok && closeErr.Code == 4002 {
				sawClose4002 = true
				break
			}
			t.Fatalf("unexpected ws error after refresh reuse: %v", err)
		}
		if frame.Op == "event" && frame.Name == "auth.revoked" {
			var rev struct {
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(frame.Body, &rev); err != nil {
				t.Fatal(err)
			}
			if rev.Reason != "refresh_reused" {
				t.Fatalf("auth.revoked reason = %q, want refresh_reused", rev.Reason)
			}
			sawRevoked = true
		}
	}
	if !sawRevoked || !sawClose4002 {
		t.Fatalf("refresh reuse WS termination: sawRevoked=%v sawClose4002=%v", sawRevoked, sawClose4002)
	}
}

// TestProtocolV2UDPByeTriggersControlPlaneLeftTeardown verifies that sending a
// ZVX2 UDP BYE control packet triggers voluntary "left" control-plane teardown
// and emits channel.member.left with reason="left".
func TestProtocolV2UDPByeTriggersControlPlaneLeftTeardown(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWS(t, run, memberWS, memberCursor)

	memberSession := joinLiveVoice(t, run, memberWS, channelID, "v2-bye-member-join1")
	waitLiveEvent(t, ownerWS, "channel.member.joined")

	memberUDP := openVoiceClient(t, run)
	defer memberUDP.Close()
	sendVoiceHeartbeat(t, memberUDP, memberSession)

	// Send ZVX2 BYE (seq 3, 0-byte payload).
	byePkt, err := protocol.EncodeControlPacket(memberSession.id, 3, memberSession.encrypted, nil, protocol.ControlOpBye, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := memberUDP.Write(byePkt); err != nil {
		t.Fatal(err)
	}

	leftFrame := waitLiveEvent(t, ownerWS, "channel.member.left")
	var leftBody struct {
		UserID    string `json:"user_id"`
		ChannelID string `json:"channel_id"`
	}
	if err := json.Unmarshal(leftFrame.Body, &leftBody); err != nil {
		t.Fatal(err)
	}
	if leftBody.UserID != fmt.Sprint(member.id) || leftBody.ChannelID != channelID {
		t.Fatalf("channel.member.left after UDP BYE = %+v, want member left", leftBody)
	}

	// Member's own control socket receives voice.authority.updated with reason="left"
	// (confirming BYE used the voluntary teardown path, not "expired").
	authFrame := waitLiveEvent(t, memberWS, "voice.authority.updated")
	var authBody struct {
		Authority              json.RawMessage `json:"authority"`
		PreviousVoiceSessionID *string         `json:"previous_voice_session_id"`
		Reason                 string          `json:"reason"`
	}
	if err := json.Unmarshal(authFrame.Body, &authBody); err != nil {
		t.Fatal(err)
	}
	if string(authBody.Authority) != "null" || authBody.PreviousVoiceSessionID == nil || *authBody.PreviousVoiceSessionID != memberSession.idHex || authBody.Reason != "left" {
		t.Fatalf("voice.authority.updated after UDP BYE = %+v, want null authority with reason=left", authBody)
	}
}

// TestProtocolV2MultiTenantServerIDRejectionAndWSOriginCheck verifies:
// 1. WS sync.subscribe with unknown meta.server_id returns op:"err" server.not_found.
// 2. WS sync.unsubscribe succeeds without closing the socket.
// 3. WS upgrade with a disallowed browser Origin returns a wrapped JSON 403 auth.forbidden.
func TestProtocolV2MultiTenantServerIDRejectionAndWSOriginCheck(t *testing.T) {
	run := startLiveRun(t)
	owner, _ := bootstrapLiveUsers(t, run)

	// Disallowed Origin returns wrapped JSON 403 auth.forbidden.
	wsURL := "ws" + strings.TrimPrefix(run.baseURL, "http") + "/api/v2/ws"
	_, resp, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"Authorization": []string{"Bearer " + owner.token},
		"Origin":        []string{"https://evil.example.com"},
	})
	if err == nil {
		t.Fatal("expected WS upgrade rejection for foreign Origin")
	}
	if resp == nil {
		t.Fatalf("missing HTTP response on Origin rejection: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Origin rejection status = %d, want 403", resp.StatusCode)
	}
	var originErr struct {
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&originErr); err != nil {
		t.Fatalf("decode Origin rejection JSON: %v", err)
	}
	if originErr.Code != "auth.forbidden" || originErr.Retryable {
		t.Fatalf("Origin rejection envelope = %+v, want auth.forbidden retryable=false", originErr)
	}

	// Open valid WS, attempt sync.subscribe with wrong server_id -> server.not_found.
	cursor := snapshotCursor(t, run, owner)
	ws, _ := openLiveWS(t, run, owner)
	defer ws.Close()

	const badSubID = "v2-wrong-server-sub1"
	if err := ws.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   badSubID,
		"name": "sync.subscribe",
		"meta": map[string]any{"server_id": "other_tenant_server"},
		"body": map[string]any{"cursor": cursor},
	}); err != nil {
		t.Fatal(err)
	}
	frame, err := readLiveWSFrame(ws, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Op != "err" || frame.ID != badSubID {
		t.Fatalf("wrong server_id reply = %+v, want op:err", frame)
	}
	var subErr struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(frame.Body, &subErr); err != nil || subErr.Code != "server.not_found" {
		t.Fatalf("wrong server_id error body = %s, want server.not_found", frame.Body)
	}

	// Valid subscribe followed by sync.unsubscribe keeps the connection alive.
	syncLiveWS(t, run, ws, cursor)
	const unsubID = "v2-unsub-server-0001"
	if err := ws.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   unsubID,
		"name": "sync.unsubscribe",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{},
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		f, err := readLiveWSFrame(ws, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if f.Op == "ok" && f.ID == unsubID && f.Name == "sync.unsubscribe" {
			return
		}
	}
	t.Fatal("timed out waiting for sync.unsubscribe ok")
}
