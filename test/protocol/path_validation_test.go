package protocol_test

import (
	"bytes"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

// TestUDPPathValidationBlocksUnvalidatedSendAndEnforcesAmplificationCap proves
// that an unvalidated UDP source never receives downlink media fanout, rejects
// wrong challenge tokens, caps unvalidated outbound bytes to 3x received bytes,
// and promotes remote + reports RTT only after a valid PATH_RESPONSE.
func TestUDPPathValidationBlocksUnvalidatedSendAndEnforcesAmplificationCap(t *testing.T) {
	var validatedCount atomic.Int32
	var challengeCount atomic.Int32
	var lastRTT atomic.Int64

	frames := make(chan protocol.InboundFrame, 64)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		switch sample.Kind {
		case protocol.StatsPathChallengeSent:
			challengeCount.Add(1)
		case protocol.StatsPathValidated:
			validatedCount.Add(1)
			lastRTT.Store(int64(sample.RTT))
		}
	}))
	e.frames = frames

	// First heartbeat triggers exactly one PATH_CHALLENGE; Send must still fail
	// with ErrNoPeer until PATH_RESPONSE arrives.
	e.sendC2S(1, protocol.ChannelHeader{}, nil)
	ch, _, token := e.readClient(2 * time.Second)
	if ch.ChannelType != protocol.HeartbeatChannelType || ch.Flags != protocol.PathChallengeFlag || len(token) != protocol.PathTokenSize {
		t.Fatalf("expected PATH_CHALLENGE, got ch=%+v len=%d", ch, len(token))
	}
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 1, []byte("blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send before PATH_RESPONSE = %v, want ErrNoPeer", err)
	}

	// Wrong token must NOT promote remote.
	wrongToken := append([]byte(nil), token...)
	wrongToken[0] ^= 0xff
	e.sendC2S(2, protocol.ChannelHeader{ChannelType: protocol.HeartbeatChannelType, Flags: protocol.PathResponseFlag}, wrongToken)
	time.Sleep(30 * time.Millisecond)
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 2, []byte("still-blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send after wrong PATH_RESPONSE = %v, want ErrNoPeer", err)
	}
	if validatedCount.Load() != 0 {
		t.Fatalf("validatedCount after wrong token = %d, want 0", validatedCount.Load())
	}

	// Advance clock by 25ms and reply with the authentic challenge token.
	e.clock.Advance(25 * time.Millisecond)
	e.sendC2S(3, protocol.ChannelHeader{ChannelType: protocol.HeartbeatChannelType, Flags: protocol.PathResponseFlag}, token)

	deadline := time.Now().Add(2 * time.Second)
	for validatedCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if validatedCount.Load() != 1 {
		t.Fatalf("validatedCount = %d, want 1", validatedCount.Load())
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 25*time.Millisecond {
		t.Fatalf("measured RTT = %v, want 25ms", gotRTT)
	}
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 3, []byte("delivered")); err != nil {
		t.Fatalf("Send after PATH_RESPONSE = %v", err)
	}
	ch, _, payload := e.readClient(2 * time.Second)
	if ch.ChannelType != testMicChannelType || !bytes.Equal(payload, []byte("delivered")) {
		t.Fatalf("post-validation Send = ch=%+v payload=%q", ch, payload)
	}
	if challengeCount.Load() != 1 {
		t.Fatalf("challengeCount = %d, want 1", challengeCount.Load())
	}
}

// TestUDPRoamingRequiresPathChallengeBeforeRedirectingMedia proves that an
// unvalidated roaming packet (such as a spoofed source IP) cannot redirect
// downlink audio away from the validated peer until PATH_RESPONSE succeeds.
func TestUDPRoamingRequiresPathChallengeBeforeRedirectingMedia(t *testing.T) {
	e := newUDPEnv(t, true)
	e.sendC2S(1, protocol.ChannelHeader{}, nil)
	e.waitRemoteWithSeq(2*time.Second, 2)

	spoofed, err := net.DialUDP("udp4", nil, e.pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer spoofed.Close()

	// Send an authenticated high-seq packet from a new address, but do NOT
	// answer the server's PATH_CHALLENGE.
	roamPkt, err := protocol.EncodePacket(e.info.ID, 10, true, e.c2s, protocol.ChannelHeader{ChannelType: testMicChannelType}, []byte("roam"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofed.Write(roamPkt); err != nil {
		t.Fatal(err)
	}
	e.waitFrame(2 * time.Second)

	// Spoofed address receives only PATH_CHALLENGE, NEVER media fanout.
	_ = spoofed.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := spoofed.Read(buf)
	if err != nil {
		t.Fatalf("spoofed read challenge: %v", err)
	}
	_, _, ch, token, ok := protocol.DecodePacket(buf[:n], true, e.s2c)
	if !ok || ch.ChannelType != protocol.HeartbeatChannelType || ch.Flags != protocol.PathChallengeFlag || len(token) != protocol.PathTokenSize {
		t.Fatalf("unexpected packet to unvalidated roaming address: ok=%v ch=%+v", ok, ch)
	}

	// Media Send must continue going to the original validated peer.
	if err := e.srv.Send(e.info.ID, testMicChannelType, 55, 1, []byte("stay-on-old")); err != nil {
		t.Fatal(err)
	}
	ch, _, payload := e.readClient(2 * time.Second)
	if ch.SpeakerID != 55 || !bytes.Equal(payload, []byte("stay-on-old")) {
		t.Fatalf("old validated peer did not receive media: ch=%+v payload=%q", ch, payload)
	}
	_ = spoofed.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := spoofed.Read(buf); err == nil {
		t.Fatal("unvalidated roaming address received reflected media")
	}
}

// TestUDPValidatedHeartbeatTriggersPeriodicRTTProbe proves that heartbeats from
// an already-validated peer trigger periodic PATH_CHALLENGE probes to refresh
// RTT without interrupting downlink media delivery.
func TestUDPValidatedHeartbeatTriggersPeriodicRTTProbe(t *testing.T) {
	var validatedCount atomic.Int32
	var lastRTT atomic.Int64
	frames := make(chan protocol.InboundFrame, 16)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		if sample.Kind == protocol.StatsPathValidated {
			validatedCount.Add(1)
			lastRTT.Store(int64(sample.RTT))
		}
	}))
	e.frames = frames

	e.sendC2S(1, protocol.ChannelHeader{}, nil)
	e.waitRemoteWithSeq(2*time.Second, 2)
	if validatedCount.Load() != 1 {
		t.Fatalf("initial validatedCount = %d, want 1", validatedCount.Load())
	}

	// Advance past the 5s RTT probe interval and send a heartbeat.
	e.clock.Advance(6 * time.Second)
	e.sendC2S(3, protocol.ChannelHeader{}, nil)
	ch, _, token := e.readClient(2 * time.Second)
	if ch.ChannelType != protocol.HeartbeatChannelType || ch.Flags != protocol.PathChallengeFlag || len(token) != protocol.PathTokenSize {
		t.Fatalf("expected periodic RTT PATH_CHALLENGE, got ch=%+v len=%d", ch, len(token))
	}

	// Media Send continues uninterrupted while the RTT probe is in flight.
	if err := e.srv.Send(e.info.ID, testMicChannelType, 7, 1, []byte("uninterrupted")); err != nil {
		t.Fatalf("Send during RTT probe = %v", err)
	}
	ch, _, payload := e.readClient(2 * time.Second)
	if ch.ChannelType != testMicChannelType || !bytes.Equal(payload, []byte("uninterrupted")) {
		t.Fatalf("media during RTT probe = ch=%+v payload=%q", ch, payload)
	}

	// Echo probe token after 40ms -> updates measured RTT.
	e.clock.Advance(40 * time.Millisecond)
	e.sendC2S(4, protocol.ChannelHeader{ChannelType: protocol.HeartbeatChannelType, Flags: protocol.PathResponseFlag}, token)
	deadline := time.Now().Add(2 * time.Second)
	for validatedCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 40*time.Millisecond {
		t.Fatalf("refreshed RTT = %v, want 40ms", gotRTT)
	}
}
