package protocol_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

// TestUDPPathValidationBlocksUnvalidatedSendAndSendsPathConfirmed proves that
// an unvalidated UDP source receives PATH_CHALLENGE (never PONG or media),
// rejects wrong tokens, and receives immediate 0x07 PATH_CONFIRMED upon valid
// PATH_RESPONSE with measured RTT.
func TestUDPPathValidationBlocksUnvalidatedSendAndSendsPathConfirmed(t *testing.T) {
	var validatedCount atomic.Int32
	var challengeCount atomic.Int32
	var confirmedCount atomic.Int32
	var lastRTT atomic.Int64

	frames := make(chan protocol.InboundFrame, 64)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		switch sample.Kind {
		case protocol.StatsPathChallengeSent:
			challengeCount.Add(1)
		case protocol.StatsPathConfirmedSent:
			confirmedCount.Add(1)
		case protocol.StatsPathValidated:
			validatedCount.Add(1)
			lastRTT.Store(int64(sample.RTT))
		}
	}))
	e.frames = frames

	// First PING triggers PATH_CHALLENGE (no PONG before validation).
	e.sendPing(1, 1001)
	frame, _ := e.readClient(2 * time.Second)
	if !frame.Control || frame.ControlOp != protocol.ControlOpPathChallenge || len(frame.Payload) != protocol.PathTokenSize {
		t.Fatalf("expected PATH_CHALLENGE, got %+v", frame)
	}
	token := append([]byte(nil), frame.Payload...)
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 1, []byte("blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send before PATH_RESPONSE = %v, want ErrNoPeer", err)
	}

	// Wrong token must NOT promote remote.
	wrongToken := append([]byte(nil), token...)
	wrongToken[0] ^= 0xff
	e.sendControl(2, protocol.ControlOpPathResponse, wrongToken)
	time.Sleep(30 * time.Millisecond)
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 2, []byte("still-blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send after wrong PATH_RESPONSE = %v, want ErrNoPeer", err)
	}
	if validatedCount.Load() != 0 {
		t.Fatalf("validatedCount after wrong token = %d, want 0", validatedCount.Load())
	}

	// Advance clock by 25ms and reply with the authentic challenge token ->
	// server immediately replies 0x07 PATH_CONFIRMED.
	e.clock.Advance(25 * time.Millisecond)
	e.sendControl(3, protocol.ControlOpPathResponse, token)
	confirmed, _ := e.readClient(2 * time.Second)
	if !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed || len(confirmed.Payload) != 0 {
		t.Fatalf("expected PATH_CONFIRMED, got %+v", confirmed)
	}
	if validatedCount.Load() != 1 || confirmedCount.Load() != 1 {
		t.Fatalf("validated=%d confirmed=%d, want 1/1", validatedCount.Load(), confirmedCount.Load())
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 25*time.Millisecond {
		t.Fatalf("measured RTT = %v, want 25ms", gotRTT)
	}

	// Validated PING now immediately replies PONG echoing the exact 8B timestamp.
	e.sendPing(4, 0x0102030405060708)
	pong, _ := e.readClient(2 * time.Second)
	if !pong.Control || pong.ControlOp != protocol.ControlOpPong || len(pong.Payload) != protocol.PingPayloadSize {
		t.Fatalf("expected PONG, got %+v", pong)
	}
	if gotTS := binary.BigEndian.Uint64(pong.Payload); gotTS != 0x0102030405060708 {
		t.Fatalf("echoed ping ts = %x, want 0x0102030405060708", gotTS)
	}

	// Media Send succeeds and reaches client.
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 3, []byte("delivered")); err != nil {
		t.Fatalf("Send after PATH_RESPONSE = %v", err)
	}
	media, _ := e.readClient(2 * time.Second)
	if media.Control || media.StreamType != testMicChannelType || !bytes.Equal(media.Payload, []byte("delivered")) {
		t.Fatalf("post-validation Send = %+v", media)
	}
	if challengeCount.Load() != 1 {
		t.Fatalf("challengeCount = %d, want 1", challengeCount.Load())
	}
}

// TestUDPRoamingRequiresPathChallengeBeforeRedirectingMedia proves that an
// unvalidated roaming packet cannot redirect downlink audio away from the
// validated peer until PATH_RESPONSE succeeds.
func TestUDPRoamingRequiresPathChallengeBeforeRedirectingMedia(t *testing.T) {
	e := newUDPEnv(t, true)
	e.sendPing(1, 100)
	e.waitRemoteWithSeq(2*time.Second, 2)

	spoofed, err := net.DialUDP("udp4", nil, e.pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer spoofed.Close()

	roamPkt, err := protocol.EncodeC2SMediaPacket(e.info.ID, 10, true, e.c2s, testMicChannelType, 0, 0, []byte("roam"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofed.Write(roamPkt); err != nil {
		t.Fatal(err)
	}
	e.waitFrame(2 * time.Second)

	_ = spoofed.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := spoofed.Read(buf)
	if err != nil {
		t.Fatalf("spoofed read challenge: %v", err)
	}
	_, _, frame, ok := protocol.DecodeS2CPacket(buf[:n], true, e.s2c)
	if !ok || !frame.Control || frame.ControlOp != protocol.ControlOpPathChallenge || len(frame.Payload) != protocol.PathTokenSize {
		t.Fatalf("unexpected packet to unvalidated roaming address: ok=%v frame=%+v", ok, frame)
	}

	if err := e.srv.Send(e.info.ID, testMicChannelType, 55, 1, []byte("stay-on-old")); err != nil {
		t.Fatal(err)
	}
	media, _ := e.readClient(2 * time.Second)
	if media.Control || media.SpeakerID != 55 || !bytes.Equal(media.Payload, []byte("stay-on-old")) {
		t.Fatalf("old validated peer did not receive media: %+v", media)
	}
	_ = spoofed.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
	if _, err := spoofed.Read(buf); err == nil {
		t.Fatal("unvalidated roaming address received reflected media")
	}
}

// TestUDPPeriodicRTTProbeWorksDuringMediaAndRecoversAfterLoss proves that
// continuous speakers still get periodic PATH_CHALLENGE probes (not only on
// PING), and that a dropped challenge resets after 10s instead of freezing RTT.
func TestUDPPeriodicRTTProbeWorksDuringMediaAndRecoversAfterLoss(t *testing.T) {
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

	e.sendPing(1, 100)
	e.waitRemoteWithSeq(2*time.Second, 2)
	if validatedCount.Load() != 1 {
		t.Fatalf("initial validatedCount = %d, want 1", validatedCount.Load())
	}

	// Advance past the 10s RTT probe interval and send a MEDIA packet (no PING).
	e.clock.Advance(11 * time.Second)
	e.sendMedia(3, testMicChannelType, 1, []byte("speaking"))
	e.waitFrame(2 * time.Second)

	// Server emits a periodic PATH_CHALLENGE even during continuous speech.
	challenge1, _ := e.readClient(2 * time.Second)
	if !challenge1.Control || challenge1.ControlOp != protocol.ControlOpPathChallenge || len(challenge1.Payload) != protocol.PathTokenSize {
		t.Fatalf("expected periodic RTT PATH_CHALLENGE on media, got %+v", challenge1)
	}

	// Simulate packet loss by NOT answering challenge1; advance 11s so the 10s
	// pending timeout resets pendingHasToken, then send another media frame.
	e.clock.Advance(11 * time.Second)
	e.sendMedia(4, testMicChannelType, 2, []byte("still-speaking"))
	e.waitFrame(2 * time.Second)

	challenge2, _ := e.readClient(2 * time.Second)
	if !challenge2.Control || challenge2.ControlOp != protocol.ControlOpPathChallenge || len(challenge2.Payload) != protocol.PathTokenSize {
		t.Fatalf("expected fresh PATH_CHALLENGE after timeout recovery, got %+v", challenge2)
	}
	if bytes.Equal(challenge1.Payload, challenge2.Payload) {
		t.Fatal("recovered challenge reused stale token")
	}

	// Echo challenge2 after 40ms -> server replies PATH_CONFIRMED and updates RTT.
	e.clock.Advance(40 * time.Millisecond)
	e.sendControl(5, protocol.ControlOpPathResponse, challenge2.Payload)
	confirmed, _ := e.readClient(2 * time.Second)
	if !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed {
		t.Fatalf("expected PATH_CONFIRMED, got %+v", confirmed)
	}
	deadline := time.Now().Add(2 * time.Second)
	for validatedCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 40*time.Millisecond {
		t.Fatalf("refreshed RTT = %v, want 40ms", gotRTT)
	}
}

// TestUDPByeStopsDownlinkDeliveryImmediately proves that an authenticated BYE
// clears the learned peer address so outbound media immediately stops.
func TestUDPByeStopsDownlinkDeliveryImmediately(t *testing.T) {
	var byeCount atomic.Int32
	frames := make(chan protocol.InboundFrame, 8)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		if sample.Kind == protocol.StatsByeReceived {
			byeCount.Add(1)
		}
	}))
	e.frames = frames

	e.sendPing(1, 50)
	e.waitRemoteWithSeq(2*time.Second, 2)

	e.sendControl(3, protocol.ControlOpBye, nil)
	deadline := time.Now().Add(2 * time.Second)
	for byeCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if byeCount.Load() != 1 {
		t.Fatalf("byeCount = %d, want 1", byeCount.Load())
	}
	if err := e.srv.Send(e.info.ID, testMicChannelType, 99, 1, []byte("after-bye")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send after BYE = %v, want ErrNoPeer", err)
	}
}
