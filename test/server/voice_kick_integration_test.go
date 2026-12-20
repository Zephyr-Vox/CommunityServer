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
//  1. Removed POST /api/v2/servers/:server_id/users/:id/kick is completely gone.
//  2. POST /api/v2/servers/:server_id/channels/:id/members/:user_id/kick evicts
//     the member from the voice channel, sends UDP 0x05 REVOCATION
//     (protocol.RevocationKicked), and emits channel.member.left strictly before
//     voice.authority.updated(reason="kicked").
//  3. Kicked member's WS control connection and access token remain valid (no re-login).
//  4. Kicked member can immediately rejoin the same voice channel and relay audio.
func TestLiveVoiceChannelKickKeepsSessionAndAllowsImmediateRejoin(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)
	memberIDStr := fmt.Sprint(member.id)

	// Removed account-kick route must not exist anymore.
	legacyStatus, _, legacyBody := liveRequest(t, run, http.MethodPost, run.serverPath("/users/"+memberIDStr+"/kick"), owner.token, "live-legacy-kick-01", "", nil)
	if legacyStatus != http.StatusNotFound && legacyStatus != http.StatusMethodNotAllowed {
		t.Fatalf("removed /users/:id/kick status = %d, want 404/405, body = %s", legacyStatus, legacyBody)
	}

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)
	ownerSession := joinLiveVoice(t, run, ownerWS, channelID, "vk-owner-join-01")

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWS(t, run, memberWS, memberCursor)
	memberSession := joinLiveVoice(t, run, memberWS, channelID, "vk-member-join-01")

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
	kickPath := run.serverPath("/channels/" + channelID + "/members/" + memberIDStr + "/kick")
	status, _, body := liveRequest(t, run, http.MethodPost, kickPath, owner.token, "live-voice-kick-01", "", nil)
	if status != http.StatusNoContent {
		t.Fatalf("voice kick status = %d, want 204, body = %s", status, body)
	}

	// Kicked member receives best-effort UDP 0x05 REVOCATION with protocol.RevocationKicked.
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
		t.Fatalf("UDP revocation frame = ok=%v id=%x frame=%+v, want RevocationKicked(%d)", ok, gotID, gotFrame, protocol.RevocationKicked)
	}

	// Kicked member receives channel.member.left strictly before
	// voice.authority.updated(reason="kicked"), and must NOT receive
	// auth.revoked or WS close.
	sawLeft := false
	sawAuthCleared := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !sawAuthCleared {
		frame, err := readLiveWSFrame(memberWS, time.Until(deadline))
		if err != nil {
			t.Fatalf("reading member WS after kick (WS must stay open): %v", err)
		}
		if frame.Op == "event" && frame.Name == "auth.revoked" {
			t.Fatalf("unexpected auth.revoked frame on channel voice kick: %s", string(frame.Body))
		}
		if frame.Op != "event" {
			continue
		}
		switch frame.Name {
		case "channel.member.left":
			var payload struct {
				UserID    string `json:"user_id"`
				ChannelID string `json:"channel_id"`
			}
			if err := json.Unmarshal(frame.Body, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.UserID == memberIDStr && payload.ChannelID == channelID {
				sawLeft = true
			}
		case "voice.authority.updated":
			var payload struct {
				Authority any    `json:"authority"`
				Reason    string `json:"reason"`
			}
			if err := json.Unmarshal(frame.Body, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.Reason == "joined" {
				continue
			}
			if !sawLeft {
				t.Fatalf("voice.authority.updated(%s) arrived before channel.member.left", payload.Reason)
			}
			if payload.Authority != nil || payload.Reason != "kicked" {
				t.Fatalf("voice.authority.updated body = %s", string(frame.Body))
			}
			sawAuthCleared = true
		}
	}
	if !sawLeft || !sawAuthCleared {
		t.Fatalf("missing kick state events: sawLeft=%v sawAuthCleared=%v", sawLeft, sawAuthCleared)
	}

	// Kicked member's HTTP access token remains valid without re-login.
	meStatus, _, meBody := liveRequest(t, run, http.MethodGet, "/api/v2/me", member.token, "", "", nil)
	if meStatus != http.StatusOK {
		t.Fatalf("/api/v2/me after kick = %d, want 200, body = %s", meStatus, meBody)
	}

	// Kicked member can immediately rejoin the same voice channel on the existing WS and relay audio.
	rejoinSession := joinLiveVoice(t, run, memberWS, channelID, "vk-member-rejoin-01")
	rejoinUDP := openVoiceClient(t, run)
	defer rejoinUDP.Close()
	sendVoiceHeartbeat(t, rejoinUDP, rejoinSession)
	rejoinSeq := uint64(3)
	waitForRelayedAudio(t, rejoinUDP, ownerUDP, rejoinSession, ownerSession, member.id, []byte("after-rejoin"), &rejoinSeq)
}
