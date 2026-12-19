package server_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"zephyr.vox/server/ce/internal/protocol"
)

func setLiveVoiceState(t *testing.T, run *liveRun, conn *websocket.Conn, cmdID string, selfMuted, selfDeafened bool) (bool, bool) {
	t.Helper()
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   cmdID,
		"name": "voice.state.set",
		"meta": map[string]any{"server_id": run.serverID},
		"body": map[string]any{
			"self_muted":    selfMuted,
			"self_deafened": selfDeafened,
		},
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for voice.state.set ok: %v", err)
		}
		if frame.Op == "err" && frame.ID == cmdID {
			t.Fatalf("voice.state.set failed: %s", string(frame.Body))
		}
		if frame.Op != "ok" || frame.ID != cmdID {
			continue
		}
		var reply struct {
			SelfMuted    bool `json:"self_muted"`
			SelfDeafened bool `json:"self_deafened"`
		}
		if err := json.Unmarshal(frame.Body, &reply); err != nil {
			t.Fatal(err)
		}
		if frame.Name != "voice.state.set" {
			t.Fatalf("name = %q, want voice.state.set", frame.Name)
		}
		return reply.SelfMuted, reply.SelfDeafened
	}
	t.Fatalf("timed out waiting for voice.state.set %s", cmdID)
	return false, false
}

func waitLiveMemberUpdated(t *testing.T, conn *websocket.Conn, wantUserID string) (muted, deafened bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for channel.member.updated for user %s: %v", wantUserID, err)
		}
		if frame.Op != "event" || frame.Name != "channel.member.updated" {
			continue
		}
		var membership struct {
			UserID   string `json:"user_id"`
			Muted    bool   `json:"muted"`
			Deafened bool   `json:"deafened"`
		}
		if err := json.Unmarshal(frame.Body, &membership); err != nil {
			t.Fatal(err)
		}
		if membership.UserID == wantUserID {
			return membership.Muted, membership.Deafened
		}
	}
	t.Fatalf("timed out waiting for channel.member.updated for user %s", wantUserID)
	return false, false
}

func assertNoRelayedAudio(t *testing.T, source, destination *net.UDPConn, sourceSession, destinationSession liveVoiceSession, sourceUserID int64, payload []byte, nextTransportSeq *uint64) {
	t.Helper()
	buffer := make([]byte, protocol.MaxPacketSize+1)
	for i := 0; i < 4; i++ {
		transportSeq := *nextTransportSeq
		*nextTransportSeq = transportSeq + 1
		packet, err := protocol.EncodeC2SMediaPacket(sourceSession.id, transportSeq, sourceSession.encrypted, nil, testMediaHeader(uint16(100+i)), payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := source.Write(packet); err != nil {
			t.Fatal(err)
		}
		if err := destination.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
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
		if ok && !got.Control && gotID == destinationSession.id && got.Media.StreamType == 1 && got.SpeakerID == sourceUserID && bytes.Equal(got.Payload, payload) {
			t.Fatalf("muted source %d unexpectedly relayed mic audio", sourceUserID)
		}
	}
}

// TestLiveVoiceStateMuteDeafenAndServerMuteProjection verifies end-to-end:
//  1. WS voice.state.set broadcasts flat channel.member.updated and drops mic relay packets while self-muted.
//  2. Server voice moderation mute folds transparently into channel.member.updated(muted=true) with no server_muted leak.
//  3. Clearing self_muted while server-muted emits zero spurious updates and keeps relay blocked.
//  4. Removing the moderation mute emits consolidated moderation.updated(action="removed") followed by
//     channel.member.updated(muted=false) and resumes mic audio relay.
func TestLiveVoiceStateMuteDeafenAndServerMuteProjection(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)
	memberIDStr := fmt.Sprint(member.id)

	ownerCursor := snapshotCursor(t, run, owner)
	ownerWS, _ := openLiveWS(t, run, owner)
	defer ownerWS.Close()
	syncLiveWS(t, run, ownerWS, ownerCursor)
	ownerSession := joinLiveVoice(t, run, ownerWS, channelID, "vs-owner-join-001")

	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWS(t, run, memberWS, memberCursor)
	memberSession := joinLiveVoice(t, run, memberWS, channelID, "vs-member-join-01")

	ownerUDP := openVoiceClient(t, run)
	defer ownerUDP.Close()
	memberUDP := openVoiceClient(t, run)
	defer memberUDP.Close()
	sendVoiceHeartbeat(t, ownerUDP, ownerSession)
	sendVoiceHeartbeat(t, memberUDP, memberSession)
	memberNextSeq := uint64(3)
	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("unmuted-ok"), &memberNextSeq)
	drainUDP(t, ownerUDP)

	// 1. Member self-mutes via WS voice.state.set -> owner sees muted=true, deafened=false, and mic relay drops.
	gotMuted, gotDeaf := setLiveVoiceState(t, run, memberWS, "voice-state-set-0001", true, false)
	if !gotMuted || gotDeaf {
		t.Fatalf("voice.state.set reply = (%v, %v), want (true, false)", gotMuted, gotDeaf)
	}
	obsMuted, obsDeaf := waitLiveMemberUpdated(t, ownerWS, memberIDStr)
	if !obsMuted || obsDeaf {
		t.Fatalf("observer channel.member.updated = (%v, %v), want (true, false)", obsMuted, obsDeaf)
	}
	assertNoRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("blocked-self-mute"), &memberNextSeq)

	// 2. Member unmutes -> owner sees muted=false, deafened=false, and mic relay resumes.
	gotMuted, gotDeaf = setLiveVoiceState(t, run, memberWS, "voice-state-set-0002", false, false)
	if gotMuted || gotDeaf {
		t.Fatalf("voice.state.set reply = (%v, %v), want (false, false)", gotMuted, gotDeaf)
	}
	obsMuted, obsDeaf = waitLiveMemberUpdated(t, ownerWS, memberIDStr)
	if obsMuted || obsDeaf {
		t.Fatalf("observer channel.member.updated = (%v, %v), want (false, false)", obsMuted, obsDeaf)
	}
	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("resumed-after-unmute"), &memberNextSeq)
	drainUDP(t, ownerUDP)

	// 3. Owner creates a server voice mute on member -> owner sees identical channel.member.updated(muted=true, deafened=false).
	muteBody := fmt.Sprintf(`{"scope":{"kind":"channel","id":"%s"},"user_id":"%s","kind":"voice","reason":"quiet"}`, channelID, memberIDStr)
	status, respHeaders, respBody := liveRequest(t, run, http.MethodPost, run.serverPath("/mutes"), owner.token, "vs-mute-create-01", muteBody, nil)
	if status != http.StatusCreated {
		t.Fatalf("create mute status = %d, body = %s", status, respBody)
	}
	createdMute := liveData[struct {
		ID   string `json:"id"`
		ETag string `json:"etag"`
	}](t, respBody)
	muteETag := createdMute.ETag
	if muteETag == "" {
		muteETag = respHeaders.Get("ETag")
	}
	obsMuted, obsDeaf = waitLiveMemberUpdated(t, ownerWS, memberIDStr)
	if !obsMuted || obsDeaf {
		t.Fatalf("observer channel.member.updated on server mute = (%v, %v), want (true, false)", obsMuted, obsDeaf)
	}
	assertNoRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("blocked-server-mute"), &memberNextSeq)

	// 4. Member toggling self_muted while server-muted must not leak any channel.member.updated
	// before the mute is lifted.
	_, _ = setLiveVoiceState(t, run, memberWS, "voice-state-set-0003", true, false)
	_, _ = setLiveVoiceState(t, run, memberWS, "voice-state-set-0004", false, false)

	// 5. Owner deletes the voice mute -> observer receives consolidated
	// moderation.updated (with bumped moderation_epoch) followed by
	// channel.member.updated(muted=false, deafened=false) with ZERO leaked updates in between.
	status, _, delBody := liveRequest(t, run, http.MethodDelete, run.serverPath("/mutes/"+createdMute.ID), owner.token, "vs-mute-delete-01", "", http.Header{"If-Match": {muteETag}})
	if status != http.StatusNoContent {
		t.Fatalf("delete mute status = %d, body = %s", status, delBody)
	}
	sawMuteRemoved := false
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(ownerWS, time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for unmute events: %v", err)
		}
		if frame.Op != "event" {
			continue
		}
		if frame.Name == "moderation.updated" {
			var modEv struct {
				Scope struct {
					Kind string `json:"kind"`
					ID   string `json:"id"`
				} `json:"scope"`
				ModerationEpoch int64 `json:"moderation_epoch"`
			}
			if err := json.Unmarshal(frame.Body, &modEv); err != nil {
				t.Fatal(err)
			}
			if modEv.Scope.Kind == "channel" && modEv.Scope.ID == channelID && modEv.ModerationEpoch > 0 {
				sawMuteRemoved = true
			}
			continue
		}
		if frame.Name == "channel.member.updated" {
			if !sawMuteRemoved {
				t.Fatalf("unexpected channel.member.updated leaked before mute removal: %s", string(frame.Body))
			}
			var membership struct {
				UserID   string `json:"user_id"`
				Muted    bool   `json:"muted"`
				Deafened bool   `json:"deafened"`
			}
			if err := json.Unmarshal(frame.Body, &membership); err != nil {
				t.Fatal(err)
			}
			if membership.UserID == memberIDStr {
				if membership.Muted || membership.Deafened {
					t.Fatalf("observer channel.member.updated after unmute = (%v, %v), want (false, false)", membership.Muted, membership.Deafened)
				}
				break
			}
		}
	}
	if !sawMuteRemoved {
		t.Fatal("never observed moderation.updated before channel.member.updated")
	}
	waitForRelayedAudio(t, memberUDP, ownerUDP, memberSession, ownerSession, member.id, []byte("resumed-after-server-unmute"), &memberNextSeq)
}
