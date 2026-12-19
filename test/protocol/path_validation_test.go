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
// an unvalidated UDP source receives PATH_CHALLENGE (purpose=0, never PONG or
// media), rejects wrong tokens, and receives immediate 0x07 PATH_CONFIRMED upon
// valid PATH_RESPONSE with measured RTT.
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

	// First PING triggers PATH_CHALLENGE with purpose=PathPurposeValidate (0) (no PONG before validation).
	e.sendPing(1, 1001)
	frame, _ := e.readClient(2 * time.Second)
	if !frame.Control || frame.ControlOp != protocol.ControlOpPathChallenge || len(frame.Payload) != protocol.PathChallengePayloadSize {
		t.Fatalf("expected 17B PATH_CHALLENGE, got %+v", frame)
	}
	if purpose := protocol.PathChallengePurpose(frame.Payload[protocol.PathTokenSize]); purpose != protocol.PathPurposeValidate {
		t.Fatalf("initial PATH_CHALLENGE purpose = %d, want PathPurposeValidate (%d)", purpose, protocol.PathPurposeValidate)
	}
	token := append([]byte(nil), frame.Payload[:protocol.PathTokenSize]...)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 1), 99, []byte("blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send before PATH_RESPONSE = %v, want ErrNoPeer", err)
	}

	// Wrong token must NOT promote remote.
	wrongToken := append([]byte(nil), token...)
	wrongToken[0] ^= 0xff
	e.sendControl(2, protocol.ControlOpPathResponse, wrongToken)
	time.Sleep(30 * time.Millisecond)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 2), 99, []byte("still-blocked")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("Send after wrong PATH_RESPONSE = %v, want ErrNoPeer", err)
	}
	if validatedCount.Load() != 0 {
		t.Fatalf("validatedCount after wrong token = %d, want 0", validatedCount.Load())
	}

	// Advance clock by 25ms and reply with the authentic 16B challenge token ->
	// server immediately replies 0x07 PATH_CONFIRMED.
	e.clock.Advance(25 * time.Millisecond)
	e.sendControl(3, protocol.ControlOpPathResponse, token)
	confirmed, _ := e.readClient(2 * time.Second)
	if !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed || len(confirmed.Payload) != 0 {
		t.Fatalf("expected PATH_CONFIRMED, got %+v", confirmed)
	}
	deadline := time.Now().Add(2 * time.Second)
	for (validatedCount.Load() < 1 || confirmedCount.Load() < 1) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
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

	// Media Send succeeds and reaches client with full ZVX2 MediaHeader.
	wantHdr := defaultTestMediaHeader(testMicChannelType, 3)
	if err := e.srv.Send(e.info.ID, wantHdr, 99, []byte("delivered")); err != nil {
		t.Fatalf("Send after PATH_RESPONSE = %v", err)
	}
	media, _ := e.readClient(2 * time.Second)
	if media.Control || media.Media != wantHdr || media.SpeakerID != 99 || !bytes.Equal(media.Payload, []byte("delivered")) {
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

	roamPkt, err := protocol.EncodeC2SMediaPacket(e.info.ID, 10, true, e.c2s, defaultTestMediaHeader(testMicChannelType, 0), []byte("roam"))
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
	if !ok || !frame.Control || frame.ControlOp != protocol.ControlOpPathChallenge || len(frame.Payload) != protocol.PathChallengePayloadSize || protocol.PathChallengePurpose(frame.Payload[protocol.PathTokenSize]) != protocol.PathPurposeValidate {
		t.Fatalf("unexpected packet to unvalidated roaming address: ok=%v frame=%+v", ok, frame)
	}

	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 1), 55, []byte("stay-on-old")); err != nil {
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
// continuous speakers still get periodic PATH_CHALLENGE probes (purpose=1,
// not only on PING), recover after packet loss, update RTT, and do NOT emit
// spurious PATH_CONFIRMED datagrams.
func TestUDPPeriodicRTTProbeWorksDuringMediaAndRecoversAfterLoss(t *testing.T) {
	var validatedCount atomic.Int32
	var confirmedCount atomic.Int32
	var lastRTT atomic.Int64
	frames := make(chan protocol.InboundFrame, 16)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		switch sample.Kind {
		case protocol.StatsPathValidated:
			validatedCount.Add(1)
			lastRTT.Store(int64(sample.RTT))
		case protocol.StatsPathConfirmedSent:
			confirmedCount.Add(1)
		}
	}))
	e.frames = frames

	e.sendPing(1, 100)
	e.waitRemoteWithSeq(2*time.Second, 2)
	deadline := time.Now().Add(2 * time.Second)
	for (validatedCount.Load() < 1 || confirmedCount.Load() < 1) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if validatedCount.Load() != 1 || confirmedCount.Load() != 1 {
		t.Fatalf("initial validated=%d confirmed=%d, want 1/1", validatedCount.Load(), confirmedCount.Load())
	}

	// Advance past the 10s RTT probe interval (still under 20s LivenessTimeout)
	// and send a MEDIA packet (no PING).
	e.clock.Advance(11 * time.Second)
	e.sendMedia(3, testMicChannelType, 1, []byte("speaking"))
	e.waitFrame(2 * time.Second)

	// Server emits a periodic purpose=1 RTT PATH_CHALLENGE even during continuous speech.
	challenge1, _ := e.readClient(2 * time.Second)
	if !challenge1.Control || challenge1.ControlOp != protocol.ControlOpPathChallenge || len(challenge1.Payload) != protocol.PathChallengePayloadSize {
		t.Fatalf("expected 17B periodic RTT PATH_CHALLENGE on media, got %+v", challenge1)
	}
	if purpose := protocol.PathChallengePurpose(challenge1.Payload[protocol.PathTokenSize]); purpose != protocol.PathPurposeRTTProbe {
		t.Fatalf("challenge1 purpose = %d, want PathPurposeRTTProbe (%d)", purpose, protocol.PathPurposeRTTProbe)
	}

	// Simulate packet loss by NOT answering challenge1; advance 11s so the 10s
	// pending timeout resets rttProbeHasToken, then send another media frame.
	e.clock.Advance(11 * time.Second)
	e.sendMedia(4, testMicChannelType, 2, []byte("still-speaking"))
	e.waitFrame(2 * time.Second)

	challenge2, _ := e.readClient(2 * time.Second)
	if !challenge2.Control || challenge2.ControlOp != protocol.ControlOpPathChallenge || len(challenge2.Payload) != protocol.PathChallengePayloadSize {
		t.Fatalf("expected fresh 17B PATH_CHALLENGE after timeout recovery, got %+v", challenge2)
	}
	if purpose := protocol.PathChallengePurpose(challenge2.Payload[protocol.PathTokenSize]); purpose != protocol.PathPurposeRTTProbe {
		t.Fatalf("challenge2 purpose = %d, want PathPurposeRTTProbe (%d)", purpose, protocol.PathPurposeRTTProbe)
	}
	token1 := challenge1.Payload[:protocol.PathTokenSize]
	token2 := challenge2.Payload[:protocol.PathTokenSize]
	if bytes.Equal(token1, token2) {
		t.Fatal("recovered challenge reused stale token")
	}

	// Echo challenge2's 16B token after 40ms -> server updates RTT WITHOUT emitting PATH_CONFIRMED.
	e.clock.Advance(40 * time.Millisecond)
	e.sendControl(5, protocol.ControlOpPathResponse, token2)

	deadline = time.Now().Add(2 * time.Second)
	for validatedCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if validatedCount.Load() != 2 {
		t.Fatalf("validatedCount = %d, want 2", validatedCount.Load())
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 40*time.Millisecond {
		t.Fatalf("refreshed RTT = %v, want 40ms", gotRTT)
	}
	_ = e.client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, protocol.MaxPacketSize)
	if n, err := e.client.Read(buf); err == nil {
		t.Fatalf("purpose=1 RTT probe unexpectedly emitted datagram (%d bytes)", n)
	}
	if confirmedCount.Load() != 1 {
		t.Fatalf("confirmedCount after purpose=1 RTT probe = %d, want 1", confirmedCount.Load())
	}
}

// TestUDPPeriodicRTTProbeDoesNotClobberMigrationOrEmitPathConfirmed proves that
// periodic PATH_CHALLENGE (purpose=1) uses a slot strictly independent from an
// active NAT migration challenge (purpose=0), never overwrites the migration
// token, and never emits PATH_CONFIRMED while migration still succeeds cleanly.
func TestUDPPeriodicRTTProbeDoesNotClobberMigrationOrEmitPathConfirmed(t *testing.T) {
	var validatedCount atomic.Int32
	var confirmedCount atomic.Int32
	var lastRTT atomic.Int64

	frames := make(chan protocol.InboundFrame, 32)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		switch sample.Kind {
		case protocol.StatsPathValidated:
			validatedCount.Add(1)
			lastRTT.Store(int64(sample.RTT))
		case protocol.StatsPathConfirmedSent:
			confirmedCount.Add(1)
		}
	}))
	e.frames = frames

	// 1. Validate initial path on client1.
	e.sendPing(1, 100)
	e.waitRemoteWithSeq(2*time.Second, 2)
	deadline := time.Now().Add(2 * time.Second)
	for (validatedCount.Load() < 1 || confirmedCount.Load() < 1) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	// 2. Advance past the 10s periodic RTT probe interval (still under 20s liveness).
	e.clock.Advance(11 * time.Second)

	// 3. Roaming peer client2 initiates NAT migration (advances high-water mark).
	client2, err := net.DialUDP("udp4", nil, e.pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	migPkt, err := protocol.EncodeC2SMediaPacket(e.info.ID, 3, true, e.c2s, defaultTestMediaHeader(testMicChannelType, 1), []byte("migrate"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Write(migPkt); err != nil {
		t.Fatal(err)
	}
	e.waitFrame(2 * time.Second)

	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := client2.Read(buf)
	if err != nil {
		t.Fatalf("client2 read migration PATH_CHALLENGE: %v", err)
	}
	_, _, migChallenge, ok := protocol.DecodeS2CPacket(buf[:n], true, e.s2c)
	if !ok || !migChallenge.Control || migChallenge.ControlOp != protocol.ControlOpPathChallenge || len(migChallenge.Payload) != protocol.PathChallengePayloadSize {
		t.Fatalf("unexpected migration challenge: ok=%v frame=%+v", ok, migChallenge)
	}
	if purpose := protocol.PathChallengePurpose(migChallenge.Payload[protocol.PathTokenSize]); purpose != protocol.PathPurposeValidate {
		t.Fatalf("migration challenge purpose = %d, want PathPurposeValidate (%d)", purpose, protocol.PathPurposeValidate)
	}
	migToken := append([]byte(nil), migChallenge.Payload[:protocol.PathTokenSize]...)

	// 4. While client2's purpose=0 migration challenge is in-flight, client1
	// sends media and triggers a periodic purpose=1 RTT probe on the old path.
	e.clock.Advance(10 * time.Millisecond)
	e.sendMedia(4, testMicChannelType, 2, []byte("old-path-media"))
	e.waitFrame(2 * time.Second)

	rttChallenge, _ := e.readClient(2 * time.Second)
	if !rttChallenge.Control || rttChallenge.ControlOp != protocol.ControlOpPathChallenge || len(rttChallenge.Payload) != protocol.PathChallengePayloadSize {
		t.Fatalf("expected 17B RTT probe on client1, got %+v", rttChallenge)
	}
	if purpose := protocol.PathChallengePurpose(rttChallenge.Payload[protocol.PathTokenSize]); purpose != protocol.PathPurposeRTTProbe {
		t.Fatalf("RTT probe purpose = %d, want PathPurposeRTTProbe (%d)", purpose, protocol.PathPurposeRTTProbe)
	}
	rttToken := append([]byte(nil), rttChallenge.Payload[:protocol.PathTokenSize]...)
	if bytes.Equal(rttToken, migToken) {
		t.Fatal("RTT probe reused migration token")
	}

	// 5. Client1 answers the purpose=1 RTT probe after 30ms: RTT updates, NO
	// PATH_CONFIRMED is sent, and client2's pending migration token remains intact.
	e.clock.Advance(30 * time.Millisecond)
	e.sendControl(5, protocol.ControlOpPathResponse, rttToken)

	deadline = time.Now().Add(2 * time.Second)
	for validatedCount.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if gotRTT := time.Duration(lastRTT.Load()); gotRTT != 30*time.Millisecond {
		t.Fatalf("RTT probe measurement = %v, want 30ms", gotRTT)
	}
	_ = e.client.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, err := e.client.Read(buf); err == nil {
		t.Fatalf("client1 unexpectedly received datagram (%d bytes) after purpose=1 RTT probe", n)
	}
	if confirmedCount.Load() != 1 {
		t.Fatalf("confirmedCount after RTT probe = %d, want 1", confirmedCount.Load())
	}

	// Downlink still routes to client1 until client2 answers migToken.
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 10), 88, []byte("still-client1")); err != nil {
		t.Fatal(err)
	}
	stillOld, _ := e.readClient(2 * time.Second)
	if stillOld.Control || !bytes.Equal(stillOld.Payload, []byte("still-client1")) {
		t.Fatalf("expected downlink on client1 before migration completes, got %+v", stillOld)
	}

	// 6. Client2 now echoes migToken -> migration succeeds and emits PATH_CONFIRMED!
	e.clock.Advance(20 * time.Millisecond)
	migResp, err := protocol.EncodeControlPacket(e.info.ID, 6, true, e.c2s, protocol.ControlOpPathResponse, migToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Write(migResp); err != nil {
		t.Fatal(err)
	}

	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client2.Read(buf)
	if err != nil {
		t.Fatalf("client2 read PATH_CONFIRMED after RTT probe: %v", err)
	}
	_, _, confirmed, ok := protocol.DecodeS2CPacket(buf[:n], true, e.s2c)
	if !ok || !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed || len(confirmed.Payload) != 0 {
		t.Fatalf("client2 expected PATH_CONFIRMED, got ok=%v frame=%+v", ok, confirmed)
	}
	deadline = time.Now().Add(2 * time.Second)
	for (validatedCount.Load() < 3 || confirmedCount.Load() < 2) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if validatedCount.Load() != 3 || confirmedCount.Load() != 2 {
		t.Fatalf("post-migration validated=%d confirmed=%d, want 3/2", validatedCount.Load(), confirmedCount.Load())
	}

	// Downlink now routes exclusively to migrated client2.
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 11), 88, []byte("now-client2")); err != nil {
		t.Fatal(err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client2.Read(buf)
	if err != nil {
		t.Fatalf("client2 read post-migration media: %v", err)
	}
	if _, _, migratedMedia, ok := protocol.DecodeS2CPacket(buf[:n], true, e.s2c); !ok || migratedMedia.Control || !bytes.Equal(migratedMedia.Payload, []byte("now-client2")) {
		t.Fatalf("client2 post-migration media = ok=%v frame=%+v", ok, migratedMedia)
	}
}

// TestUDPByeStopsDownlinkDeliveryImmediately proves that an authenticated BYE
// immediately removes the session from Manager, invokes SetByeBarrierHandler
// (not SetExpiryBarrierHandler), and rejects further downlink Send calls.
func TestUDPByeStopsDownlinkDeliveryImmediately(t *testing.T) {
	var byeCount atomic.Int32
	frames := make(chan protocol.InboundFrame, 8)
	e := newUDPEnvWithHandler(t, true, func(f protocol.InboundFrame) { frames <- f }, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		if sample.Kind == protocol.StatsByeReceived {
			byeCount.Add(1)
		}
	}))
	e.frames = frames

	byeBarrierCh := make(chan [16]byte, 1)
	expiryBarrierCh := make(chan [16]byte, 1)
	e.mgr.SetByeBarrierHandler(func(_ int64, id [16]byte, drain protocol.SessionSendDrain) {
		if drain != nil {
			drain()
		}
		byeBarrierCh <- id
	})
	e.mgr.SetExpiryBarrierHandler(func(_ int64, id [16]byte, _ protocol.SessionSendDrain) {
		expiryBarrierCh <- id
	})

	e.sendPing(1, 50)
	e.waitRemoteWithSeq(2*time.Second, 2)

	e.sendControl(3, protocol.ControlOpBye, nil)
	select {
	case id := <-byeBarrierCh:
		if id != e.info.ID {
			t.Fatalf("bye barrier session id = %x, want %x", id, e.info.ID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetByeBarrierHandler")
	}
	deadline := time.Now().Add(2 * time.Second)
	for byeCount.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if byeCount.Load() != 1 {
		t.Fatalf("byeCount = %d, want 1", byeCount.Load())
	}
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 1), 99, []byte("after-bye")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send after BYE = %v, want ErrSessionNotFound", err)
	}
	select {
	case id := <-expiryBarrierCh:
		t.Fatalf("BYE unexpectedly triggered SetExpiryBarrierHandler for %x", id)
	default:
	}
}
