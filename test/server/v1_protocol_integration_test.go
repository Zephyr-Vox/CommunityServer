package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestProtocolV1ColdStartInvisibleHasNoOnlineLeak verifies that sending
// initial_presence="invisible" in sync.hello never broadcasts an intermediate
// "online" presence update to other connected users.
func TestProtocolV1ColdStartInvisibleHasNoOnlineLeak(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, ownerWS, ownerCursor)

	// Drain owner's own online event before member connects.
	waitLiveEvent(t, ownerWS, "presence.updated")

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWSWithID(t, memberWS, 1, memberCursor, "invisible")

	// Owner should not observe an "online" presence event for member.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(ownerWS, time.Until(deadline))
		if err != nil {
			break
		}
		if frame.Type != "state.event" || frame.stateEventType() != "presence.updated" {
			continue
		}
		var ev struct {
			Payload struct {
				User struct {
					ID       string `json:"id"`
					Presence struct {
						Status string `json:"status"`
					} `json:"presence"`
				} `json:"user"`
			} `json:"payload"`
		}
		if err := json.Unmarshal(frame.Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Payload.User.ID == fmt.Sprint(member.id) && ev.Payload.User.Presence.Status != "offline" {
			t.Fatalf("invisible cold start leaked presence %q to owner", ev.Payload.User.Presence.Status)
		}
	}
}

// TestProtocolV1WSReconnectReplacesAndVoiceAttachZeroAudioDrop verifies that
// an abrupt WS drop leaves UDP voice detached and relaying audio seamlessly
// while the client reconnects with ?replaces=<old_control_id> and reclaims the
// same voice session via WS voice.attach.
func TestProtocolV1WSReconnectReplacesAndVoiceAttachZeroAudioDrop(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, ownerWS, ownerCursor)
	ownerSession := joinLiveVoice(t, ownerWS, channelID, "v1-owner-join-0001")

	memberCursor := snapshotCursor(t, run, member)
	memberWS1, memberControlID1 := openLiveWS(t, run, member)
	syncLiveWS(t, memberWS1, memberCursor)
	memberSession := joinLiveVoice(t, memberWS1, channelID, "v1-member-join-0001")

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
	// detached voice session via voice.attach without regenerating UDP keys.
	memberSnapCursor := snapshotCursor(t, run, member)
	memberWS2, memberControlID2 := openLiveWSWithReplaces(t, run, member, memberControlID1)
	defer memberWS2.Close()
	if memberControlID2 == memberControlID1 {
		t.Fatalf("new WS reused old control_connection_id %s", memberControlID1)
	}
	syncLiveWS(t, memberWS2, memberSnapCursor)

	if err := memberWS2.WriteJSON(map[string]any{
		"type":       "voice.attach",
		"request_id": "v1-member-attach-01",
		"data": map[string]any{
			"voice_session_id": memberSession.idHex,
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
		if frame.Type == "command.error" && frame.RequestID == "v1-member-attach-01" {
			t.Fatalf("voice.attach failed: %s", frame.Data)
		}
		if frame.Type == "command.ok" && frame.RequestID == "v1-member-attach-01" {
			var ack struct {
				CommandType    string `json:"command_type"`
				VoiceSessionID string `json:"voice_session_id"`
			}
			if err := json.Unmarshal(frame.Data, &ack); err != nil {
				t.Fatal(err)
			}
			if ack.CommandType != "voice.attach" || ack.VoiceSessionID != memberSession.idHex {
				t.Fatalf("voice.attach ack = %+v", ack)
			}
			attached = true
		}
	}
	if !attached {
		t.Fatal("timed out waiting for voice.attach command.ok")
	}

	// Audio continues uninterrupted on the same UDP socket and session tuple.
	waitForRelayedAudio(t, ownerUDP, memberUDP, ownerSession, memberSession, owner.id, []byte("after-attach"), &ownerNextSeq)

	// Clean normal WS close (1000) immediately revokes voice without grace.
	_ = memberWS2.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"), time.Now().Add(time.Second))
	waitLiveEvent(t, ownerWS, "channel.member.left")
}

// TestProtocolV1RefreshGraceReplayAndReuseRevokesLiveWS verifies that retrying
// POST /api/v1/auth/refresh with the same Idempotency-Key succeeds cleanly,
// whereas presenting a rotated refresh token with a new key triggers
// auth.refresh_reused and closes active WS connections with 4002 auth.revoked.
func TestProtocolV1RefreshGraceReplayAndReuseRevokesLiveWS(t *testing.T) {
	run := startLiveRun(t)
	_, _ = bootstrapLiveUsers(t, run)

	status, _, body := liveRequest(t, run, http.MethodPost, "/api/v1/auth/local/login", "", "", "", `{"username":"member","password":"secret123","device_id":"refresh-dev"}`, nil)
	if status != http.StatusOK {
		t.Fatalf("login status = %d, body = %s", status, body)
	}
	login := liveData[struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}](t, body)

	user := liveUser{token: login.AccessToken}
	cursor := snapshotCursor(t, run, user)
	ws, _ := openLiveWS(t, run, user)
	defer ws.Close()
	syncLiveWS(t, ws, cursor)

	refreshReq := fmt.Sprintf(`{"refresh_token":%q}`, login.RefreshToken)
	status1, _, body1 := liveRequest(t, run, http.MethodPost, "/api/v1/auth/refresh", "", "v1-refresh-idem-0001", "", refreshReq, nil)
	if status1 != http.StatusOK {
		t.Fatalf("first refresh status = %d, body = %s", status1, body1)
	}
	// Same refresh_token + same Idempotency-Key within 30s grace -> safe replay.
	status2, _, body2 := liveRequest(t, run, http.MethodPost, "/api/v1/auth/refresh", "", "v1-refresh-idem-0001", "", refreshReq, nil)
	if status2 != http.StatusOK {
		t.Fatalf("grace replay refresh status = %d, body = %s", status2, body2)
	}
	r1 := liveData[struct {
		RefreshToken string `json:"refresh_token"`
	}](t, body1)
	r2 := liveData[struct {
		RefreshToken string `json:"refresh_token"`
	}](t, body2)
	if r1.RefreshToken == "" || r1.RefreshToken == login.RefreshToken || r2.RefreshToken != r1.RefreshToken {
		t.Fatalf("grace replay rotated/mismatched refresh token: r1=%q r2=%q", r1.RefreshToken, r2.RefreshToken)
	}

	// Same old refresh_token + DIFFERENT Idempotency-Key -> theft detected!
	status3, _, body3 := liveRequest(t, run, http.MethodPost, "/api/v1/auth/refresh", "", "v1-refresh-thief-002", "", refreshReq, nil)
	if status3 != http.StatusUnauthorized {
		t.Fatalf("reused refresh status = %d, want 401, body = %s", status3, body3)
	}
	var errEnv struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body3, &errEnv); err != nil || errEnv.Code != "auth.refresh_reused" {
		t.Fatalf("reused refresh envelope = %s", body3)
	}

	// Active WS connection must receive auth.revoked(refresh_reused) and close 4002.
	sawRevoked := false
	sawClose4002 := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !sawClose4002 {
		frame, err := readLiveWSFrame(ws, time.Until(deadline))
		if err != nil {
			if closeErr, ok := err.(*websocket.CloseError); ok && closeErr.Code == 4002 {
				sawClose4002 = true
				break
			}
			t.Fatalf("unexpected ws error after refresh reuse: %v", err)
		}
		if frame.Type == "auth.revoked" {
			var rev struct {
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(frame.Data, &rev); err != nil {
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
