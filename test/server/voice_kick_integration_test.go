package server_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

// TestLiveVoiceChannelKickKeepsSessionAndAllowsImmediateRejoin verifies end-to-end:
//  1. Legacy POST /api/v1/users/:id/kick is completely gone.
//  2. POST /api/v1/channels/:id/members/:user_id/kick evicts the member from the
//     voice channel, sends UDP 0x05 REVOCATION (RevocationKicked = 0x03), and
//     emits channel.member.left strictly before voice.authority.updated(kicked).
//  3. Kicked member's WS control connection and access token remain valid (no re-login).
//  4. Kicked member can immediately rejoin the same voice channel and relay audio.
func TestLiveVoiceChannelKickKeepsSessionAndAllowsImmediateRejoin(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)
	memberIDStr := fmt.Sprint(member.id)

	// Legacy account-kick route must not exist anymore.
	legacyStatus, _, legacyBody := liveRequest(t, run, http.MethodPost, "/api/v1/users/"+memberIDStr+"/kick", owner.token, "live-legacy-kick-01", "", "", nil)
	if legacyStatus != http.StatusNotFound && legacyStatus != http.StatusMethodNotAllowed {
		t.Fatalf("legacy /users/:id/kick status = %d, want 404/405, body = %s", legacyStatus, legacyBody)
	}

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, ownerWS, ownerCursor)
	ownerSession := joinLiveVoice(t, ownerWS, channelID, "vk-owner-join-01")

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWS(t, memberWS, memberCursor)
	memberSession := joinLiveVoice(t, memberWS, channelID, "vk-member-join-01")

	ownerUDP := openVoiceClient(t, run)
	defer ownerUDP.Close()
	memberUDP := openVoiceClient(t, run)
	defer memberUDP.Close()
	sendVoiceHeartbeat(t, ownerUDP, ownerSession)
	sendVoiceHeartbeat(t, memberUDP, memberSession)

	memberSeq := uint64(3)
	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("before-kick"), &memberSeq)
	drainUDP(t, ownerUDP)

	// Owner kicks member out of the voice channel.
	kickPath := "/api/v1/channels/" + channelID + "/members/" + memberIDStr + "/kick"
	status, _, body := liveRequest(t, run, http.MethodPost, kickPath, owner.token, "live-voice-kick-01", "", "", nil)
	if status != http.StatusNoContent {
		t.Fatalf("voice kick status = %d, want 204, body = %s", status, body)
	}

	// Kicked member receives best-effort UDP 0x05 REVOCATION with byte 0x03 (RevocationKicked).
	buf := make([]byte, protocol.MaxPacketSize+1)
	if err := memberUDP.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, err := memberUDP.Read(buf)
	if err != nil {
		t.Fatalf("reading UDP revocation after kick: %v", err)
	}
	gotID, _, gotFrame, ok := protocol.DecodeS2CPacket(buf[:n], memberSession.encrypted, nil)
	if !ok || gotID != memberSession.id || !gotFrame.Control || gotFrame.ControlOp != protocol.ControlOpRevocation ||
		len(gotFrame.Payload) != 1 || gotFrame.Payload[0] != byte(protocol.RevocationKicked) {
		t.Fatalf("UDP revocation frame = ok=%v id=%x frame=%+v, want RevocationKicked(0x03)", ok, gotID, gotFrame)
	}

	// Kicked member receives channel.member.left strictly before voice.authority.updated(reason="kicked"),
	// and must NOT receive auth.revoked or WS close.
	sawLeft := false
	sawAuthCleared := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !sawAuthCleared {
		frame, err := readLiveWSFrame(memberWS, time.Until(deadline))
		if err != nil {
			t.Fatalf("reading member WS after kick (WS must stay open): %v", err)
		}
		if frame.Type == "auth.revoked" {
			t.Fatalf("unexpected auth.revoked frame on channel voice kick: %s", string(frame.Data))
		}
		if frame.Type != "state.event" {
			continue
		}
		switch frame.stateEventType() {
		case "channel.member.left":
			var ev struct {
				Payload struct {
					UserID    string `json:"user_id"`
					ChannelID string `json:"channel_id"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(frame.Data, &ev); err != nil {
				t.Fatal(err)
			}
			if ev.Payload.UserID == memberIDStr && ev.Payload.ChannelID == channelID {
				sawLeft = true
			}
		case "voice.authority.updated":
			var ev struct {
				Payload struct {
					Authority any    `json:"authority"`
					Reason    string `json:"reason"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(frame.Data, &ev); err != nil {
				t.Fatal(err)
			}
			if ev.Payload.Reason == "joined" {
				continue
			}
			if !sawLeft {
				t.Fatalf("voice.authority.updated(%s) arrived before channel.member.left", ev.Payload.Reason)
			}
			if ev.Payload.Authority != nil || ev.Payload.Reason != "kicked" {
				t.Fatalf("voice.authority.updated payload = %s", string(frame.Data))
			}
			sawAuthCleared = true
		}
	}
	if !sawLeft || !sawAuthCleared {
		t.Fatalf("missing kick state events: sawLeft=%v sawAuthCleared=%v", sawLeft, sawAuthCleared)
	}

	// Kicked member's HTTP access token remains valid without re-login.
	meStatus, _, meBody := liveRequest(t, run, http.MethodGet, "/api/v1/me", member.token, "", "", "", nil)
	if meStatus != http.StatusOK {
		t.Fatalf("/api/v1/me after kick = %d, want 200, body = %s", meStatus, meBody)
	}

	// Kicked member can immediately rejoin the same voice channel on the existing WS and relay audio.
	rejoinSession := joinLiveVoice(t, memberWS, channelID, "vk-member-rejoin-01")
	rejoinUDP := openVoiceClient(t, run)
	defer rejoinUDP.Close()
	sendVoiceHeartbeat(t, rejoinUDP, rejoinSession)
	rejoinSeq := uint64(3)
	waitForRelayedAudio(t, rejoinUDP, ownerUDP, rejoinSession, ownerSession, member.id, []byte("after-rejoin"), &rejoinSeq)
}
