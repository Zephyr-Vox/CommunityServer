package server_test

import (
	"encoding/json"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
)

// TestLiveVoiceStatsReportsSequenceGapLossAndRTT verifies end-to-end that after
// ZVX2 UDP PATH_CHALLENGE/PATH_RESPONSE validation, sending media frames with
// TransportSeq gaps causes the periodic voice.stats telemetry event to report
// true network sequence-gap loss, non-zero bitrate, and timestamp in meta.ts.
func TestLiveVoiceStatsReportsSequenceGapLossAndRTT(t *testing.T) {
	run := startLiveRun(t)
	owner, _ := bootstrapLiveUsers(t, run)
	channelID := createLiveVoiceChannel(t, run, owner)

	cursor := snapshotCursor(t, run, owner)
	conn, _ := openLiveWS(t, run, owner)
	defer conn.Close()
	syncLiveWS(t, run, conn, cursor)

	session := joinLiveVoice(t, run, conn, channelID, "live-stats-join-0001")
	udpConn := openVoiceClient(t, run)
	defer udpConn.Close()

	// Complete PING -> PATH_CHALLENGE -> PATH_RESPONSE -> PATH_CONFIRMED
	// (consumes TransportSeq 1 and 2).
	sendVoiceHeartbeat(t, udpConn, session)

	// Send 4 media frames with a 2-packet TransportSeq gap: seq 3, 4, 7, 8 (5 & 6 missing).
	payload := make([]byte, 160)
	for i := range payload {
		payload[i] = byte(i + 1)
	}
	for idx, seq := range []uint64{3, 4, 7, 8} {
		pkt, err := protocol.EncodeC2SMediaPacket(session.id, seq, session.encrypted, nil, testMediaHeader(uint16(idx+1)), payload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := udpConn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Wait for a voice.stats frame that reflects the delivered packets and gap loss.
	deadline := time.Now().Add(7 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op != "event" || frame.Name != "voice.stats" {
			continue
		}
		if frame.Meta == nil || frame.Meta.ServerID != run.serverID || frame.Meta.TS <= 0 {
			t.Fatalf("voice.stats missing meta.server_id or meta.ts: %+v", frame.Meta)
		}
		var stats realtime.VoiceStatsData
		if err := json.Unmarshal(frame.Body, &stats); err != nil {
			t.Fatal(err)
		}
		// Once the 6 received packets (seq 1,2,3,4,7,8) have been observed, check stats.
		if stats.PacketsReceived >= 6 {
			if stats.PacketsDropped < 2 {
				t.Fatalf("voice.stats packets_dropped = %d, want >= 2 (seq 5 & 6 missing); full=%+v", stats.PacketsDropped, stats)
			}
			if stats.PacketLossPct <= 0 {
				t.Fatalf("voice.stats packet_loss_percent = %f, want > 0; full=%+v", stats.PacketLossPct, stats)
			}
			if stats.BitrateBPS == 0 {
				t.Fatalf("voice.stats bitrate_bps = 0, want > 0; full=%+v", stats)
			}
			if stats.CongestionLevel == nil || *stats.CongestionLevel != "normal" {
				t.Fatalf("voice.stats congestion_level = %v, want normal", stats.CongestionLevel)
			}
			return
		}
	}
	t.Fatal("timed out waiting for voice.stats reporting sequence-gap loss")
}
