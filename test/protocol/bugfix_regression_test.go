package protocol_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

// TestIngressLimiterSingleIPFloodCannotStarveGlobalBudget proves that per-source
// exhaustion is checked before consuming the shared global bucket.
func TestIngressLimiterSingleIPFloodCannotStarveGlobalBudget(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	limiter, err := protocol.NewIngressLimiter(protocol.IngressLimits{
		GlobalPacketsPerSec: 4,
		GlobalBurst:         4,
		SourcePacketsPerSec: 2,
		SourceBurst:         2,
		SourceEntryLimit:    16,
		SourceEntryTTL:      time.Minute,
	}, clock.Now)
	if err != nil {
		t.Fatal(err)
	}
	attacker := netip.MustParseAddr("192.0.2.10")
	victim := netip.MustParseAddr("192.0.2.20")

	allowed := 0
	for range 50 {
		if limiter.Allow(attacker, clock.Now()) == protocol.IngressAllowed {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("attacker allowed = %d, want 2", allowed)
	}
	// The remaining 2 tokens of the global burst must still be available to victim.
	for i := range 2 {
		if got := limiter.Allow(victim, clock.Now()); got != protocol.IngressAllowed {
			t.Fatalf("victim packet %d = %d, want IngressAllowed", i, got)
		}
	}
}

// TestTokenBucketBackwardClockStepDoesNotFreeze verifies that a backward
// wall-clock jump re-anchors the bucket instead of stalling future refills.
func TestTokenBucketBackwardClockStepDoesNotFreeze(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	bucket := protocol.NewTokenBucketAt(10, 1, func() time.Time { return now }, now)
	if !bucket.TakeAt(now) {
		t.Fatal("initial token unavailable")
	}
	if bucket.TakeAt(now) {
		t.Fatal("bucket should be empty")
	}
	// Step backward by 1 hour; bucket stays empty at the backward instant,
	// then refills normally once time advances 100ms from the new anchor.
	jumpedBack := now.Add(-time.Hour)
	if bucket.TakeAt(jumpedBack) {
		t.Fatal("backward step should not create tokens immediately")
	}
	if !bucket.TakeAt(jumpedBack.Add(150 * time.Millisecond)) {
		t.Fatal("bucket stayed frozen after backward clock step")
	}
}

// TestUDPInboundMediaRejectsEmptyPayload proves that registered media channels
// reject 0-byte payloads at the UDP boundary rather than passing them to Relay.
func TestUDPInboundMediaRejectsEmptyPayload(t *testing.T) {
	e := newUDPEnv(t, true)
	e.sendMedia(1, testMicChannelType, 0, nil)
	e.expectNoFrame(100 * time.Millisecond)

	e.sendMedia(2, testMicChannelType, 1, []byte("ok"))
	frame := e.waitFrame(time.Second)
	if frame.TransportSeq != 2 || string(frame.Payload) != "ok" {
		t.Fatalf("valid frame after empty media = %+v", frame)
	}
}

// TestUDPByeDoesNotExtendTTLAndInvokesByeBarrierHandler verifies Protocol v2
// §8.2 BYE invariants:
//   - Client BYE immediately deactivates/removes the session without sliding
//     SessionTTL or LivenessTimeout.
//   - BYE invokes SetByeBarrierHandler (and NEVER SetExpiryBarrierHandler).
//   - A BYE arriving after LivenessTimeout cannot rescue or extend the expired
//     session (it triggers lazy expiry via SetExpiryBarrierHandler instead).
func TestUDPByeDoesNotExtendTTLAndInvokesByeBarrierHandler(t *testing.T) {
	type teardownEvent struct {
		userID    int64
		sessionID [16]byte
		drain     protocol.SessionSendDrain
	}
	e := newUDPEnv(t, true)
	byeCh := make(chan teardownEvent, 4)
	expiryCh := make(chan teardownEvent, 4)
	e.mgr.SetByeBarrierHandler(func(userID int64, sessionID [16]byte, drain protocol.SessionSendDrain) {
		byeCh <- teardownEvent{userID: userID, sessionID: sessionID, drain: drain}
	})
	e.mgr.SetExpiryBarrierHandler(func(userID int64, sessionID [16]byte, drain protocol.SessionSendDrain) {
		expiryCh <- teardownEvent{userID: userID, sessionID: sessionID, drain: drain}
	})

	// 1. Validate path at t0, advance 10s, then send BYE.
	e.sendPing(1, 100)
	e.waitRemoteWithSeq(2*time.Second, 2)

	e.clock.Advance(10 * time.Second)
	e.sendControl(3, protocol.ControlOpBye, nil)

	select {
	case ev := <-byeCh:
		if ev.userID != 42 || ev.sessionID != e.info.ID || ev.drain == nil {
			t.Fatalf("unexpected bye barrier event: %+v", ev)
		}
		if _, ok := e.mgr.Get(e.info.ID); ok {
			t.Fatal("session remained alive after BYE (TTL/liveness must not be extended)")
		}
		if e.mgr.Len() != 0 {
			t.Fatalf("manager Len after BYE = %d, want 0", e.mgr.Len())
		}
		if _, stagedDrain, ok := e.mgr.GetStaged(e.info.ID); ok || stagedDrain == nil {
			t.Fatalf("GetStaged before BYE drain = (ok=%v, drain=%v), want retained barrier", ok, stagedDrain != nil)
		}
		ev.drain()
		if _, stagedDrain, ok := e.mgr.GetStaged(e.info.ID); ok || stagedDrain != nil {
			t.Fatalf("GetStaged after BYE drain = (ok=%v, drain=%v), want cleared", ok, stagedDrain != nil)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetByeBarrierHandler on active BYE")
	}
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send after BYE = %v, want ErrSessionNotFound", err)
	}
	e.clock.Advance(protocol.SessionTTL)
	if purged := e.mgr.Purge(); purged != 0 {
		t.Fatalf("Purge after BYE = %d, want 0", purged)
	}
	select {
	case ev := <-expiryCh:
		t.Fatalf("unexpected SetExpiryBarrierHandler after BYE: %+v", ev)
	default:
	}

	// 2. A BYE arriving after LivenessTimeout (20s) must NOT extend or rescue
	// the session: lazy expiry fires SetExpiryBarrierHandler, not SetByeBarrierHandler.
	info2, err := activateSession(t, e.mgr, 42, "dev-expired-bye", true)
	if err != nil {
		t.Fatal(err)
	}
	c2s2, s2c2, err := protocol.DeriveDirectionKeys(info2.ID, info2.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	e.info, e.c2s, e.s2c = info2, c2s2, s2c2
	e.sendPing(1, 200)
	e.waitRemoteWithSeq(2*time.Second, 2)

	e.clock.Advance(protocol.LivenessTimeout)
	e.sendControl(3, protocol.ControlOpBye, nil)

	select {
	case ev := <-expiryCh:
		if ev.userID != 42 || ev.sessionID != info2.ID {
			t.Fatalf("unexpected expiry event: %+v", ev)
		}
		if ev.drain != nil {
			ev.drain()
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SetExpiryBarrierHandler on post-liveness BYE")
	}
	select {
	case ev := <-byeCh:
		t.Fatalf("SetByeBarrierHandler unexpectedly invoked for already-expired session: %+v", ev)
	case <-time.After(80 * time.Millisecond):
	}
}

// TestUDPLivenessTimeoutExpiresActiveSessionAfterKeepalivesCease proves that
// pre-traffic bootstrap uses SessionTTL (90s), while once the first valid UDP
// packet arrives, active LivenessTimeout (20s) expires the session as soon as
// keepalives cease even though SessionTTL still has 70s remaining.
func TestUDPLivenessTimeoutExpiresActiveSessionAfterKeepalivesCease(t *testing.T) {
	e := newUDPEnv(t, true)
	expiredCh := make(chan [16]byte, 4)
	e.mgr.SetExpiryBarrierHandler(func(_ int64, sessionID [16]byte, drain protocol.SessionSendDrain) {
		if drain != nil {
			drain()
		}
		expiredCh <- sessionID
	})

	// Before any UDP traffic, advancing 25s (> LivenessTimeout=20s, < SessionTTL=90s)
	// must NOT expire the bootstrap session.
	e.clock.Advance(25 * time.Second)
	if n := e.mgr.Purge(); n != 0 {
		t.Fatalf("pre-traffic Purge after 25s = %d, want 0", n)
	}
	if _, ok := e.mgr.Get(e.info.ID); !ok {
		t.Fatal("pre-traffic session expired before SessionTTL")
	}

	// First valid UDP packet + path validation arms LivenessTimeout (20s).
	e.sendPing(1, 1000)
	e.waitRemoteWithSeq(2*time.Second, 2)

	// Keepalive PING at +15s slides livenessDeadline forward; PONG confirms live.
	e.clock.Advance(15 * time.Second)
	e.sendPing(3, 2000)
	pong, _ := e.readClient(2 * time.Second)
	if !pong.Control || pong.ControlOp != protocol.ControlOpPong || binary.BigEndian.Uint64(pong.Payload) != 2000 {
		t.Fatalf("expected PONG for keepalive, got %+v", pong)
	}

	// Keepalives now cease: at +19s session is still alive.
	e.clock.Advance(protocol.LivenessTimeout - time.Second)
	if n := e.mgr.Purge(); n != 0 {
		t.Fatalf("Purge at 19s silence = %d, want 0", n)
	}
	if _, ok := e.mgr.Get(e.info.ID); !ok {
		t.Fatal("session expired before LivenessTimeout (20s)")
	}

	// At +20s (protocol.LivenessTimeout), session expires despite 70s of SessionTTL left.
	e.clock.Advance(time.Second)
	if n := e.mgr.Purge(); n != 1 {
		t.Fatalf("Purge at LivenessTimeout (20s) = %d, want 1", n)
	}
	select {
	case id := <-expiredCh:
		if id != e.info.ID {
			t.Fatalf("expired session id = %x, want %x", id, e.info.ID)
		}
	case <-time.After(time.Second):
		t.Fatal("expiry callback did not fire at LivenessTimeout")
	}
	if _, ok := e.mgr.Get(e.info.ID); ok {
		t.Fatal("session remained active after LivenessTimeout")
	}
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("late")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send after LivenessTimeout = %v, want ErrSessionNotFound", err)
	}

	// Also verify lazy expiry after a first valid media packet + 20s silence.
	info2, err := activateSession(t, e.mgr, 42, "dev-media-liveness", true)
	if err != nil {
		t.Fatal(err)
	}
	c2s2, s2c2, err := protocol.DeriveDirectionKeys(info2.ID, info2.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	e.info, e.c2s, e.s2c = info2, c2s2, s2c2
	e.sendMedia(1, testMicChannelType, 1, []byte("first-audio"))
	e.waitFrame(2 * time.Second)

	e.clock.Advance(protocol.LivenessTimeout)
	if _, ok := e.mgr.Get(info2.ID); ok {
		t.Fatal("media-activated session did not expire lazily at LivenessTimeout")
	}
	select {
	case id := <-expiredCh:
		if id != info2.ID {
			t.Fatalf("lazy expired session id = %x, want %x", id, info2.ID)
		}
	case <-time.After(time.Second):
		t.Fatal("lazy expiry callback did not fire at LivenessTimeout")
	}
}

// TestUDPNonBlockingControlWorkerDoesNotStallReadLoopUnderPressure proves that
// when a slow Send WriteTo holds Session.sendMu and control replies saturate the
// bounded controlCh worker queue (1024 entries), the UDP read loop neither
// deadlocks on sendMu nor blocks on controlCh, continuing to process both
// control bursts and media frames across sessions immediately.
func TestUDPNonBlockingControlWorkerDoesNotStallReadLoopUnderPressure(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr, err := protocol.NewManagerWithLimits(clock.Now, protocol.Limits{
		SessionPacketsPerSec: 10_000,
		SessionBurst:         10_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}

	frames := make(chan protocol.InboundFrame, 64)
	var heartbeatCount atomic.Int64
	ingressLimits := protocol.IngressLimits{
		GlobalPacketsPerSec: 20_000,
		GlobalBurst:         20_000,
		SourcePacketsPerSec: 10_000,
		SourceBurst:         10_000,
		SourceEntryLimit:    64,
		SourceEntryTTL:      time.Minute,
	}
	srv, err := protocol.NewUDPServer(mgr, registry, func(f protocol.InboundFrame) {
		f.Payload = append([]byte(nil), f.Payload...)
		frames <- f
	}, ingressLimits, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		if sample.Kind == protocol.StatsHeartbeatReceived {
			heartbeatCount.Add(1)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}

	underlying, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	_ = underlying.SetReadBuffer(2 << 20)
	pc := &blockingPacketConn{
		PacketConn: underlying,
		started:    make(chan struct{}),
		release:    make(chan struct{}),
	}
	var releaseOnce sync.Once
	releaseWrite := func() { releaseOnce.Do(func() { close(pc.release) }) }

	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	// LIFO cleanup: release blocked WriteTo BEFORE srv.Close() waits on workers.
	t.Cleanup(func() { _ = srv.Close() })
	t.Cleanup(releaseWrite)

	client1, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client1.Close()
	client2, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	sess1, err := activateSession(t, mgr, 42, "dev-1", false)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := activateSession(t, mgr, 43, "dev-2", false)
	if err != nil {
		t.Fatal(err)
	}

	// Validate both client paths.
	pingPayload := make([]byte, protocol.PingPayloadSize)
	for _, pair := range []struct {
		conn *net.UDPConn
		id   [16]byte
	}{
		{client1, sess1.ID},
		{client2, sess2.ID},
	} {
		pkt, err := protocol.EncodeControlPacket(pair.id, 1, false, nil, protocol.ControlOpPing, pingPayload)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pair.conn.Write(pkt); err != nil {
			t.Fatal(err)
		}
		validateUDPPath(t, pair.conn, pair.id, false, nil, nil, 2)
	}

	// Block sess1's sendMu inside a slow WriteTo syscall.
	pc.BlockNextWrite()
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.Send(sess1.ID, defaultTestMediaHeader(testMicChannelType, 1), 99, []byte("blocked-write"))
	}()
	select {
	case <-pc.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for blocked Send WriteTo")
	}

	// Flood sess1 with 1200 PINGs (> 1024-entry controlCh capacity) in small
	// batches while sess1.sendMu is held. The first PONG parks runControlWorker
	// on sess1.sendMu, the next 1024 fill controlCh, and overflow drops without
	// stalling handleDatagram.
	const (
		batches   = 20
		batchSize = 60
	)
	seq := uint64(3)
	for b := range batches {
		target := int64((b + 1) * batchSize)
		for range batchSize {
			binary.BigEndian.PutUint64(pingPayload, seq)
			pkt, err := protocol.EncodeControlPacket(sess1.ID, seq, false, nil, protocol.ControlOpPing, pingPayload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := client1.Write(pkt); err != nil {
				t.Fatal(err)
			}
			seq++
		}
		deadline := time.Now().Add(2 * time.Second)
		for heartbeatCount.Load() < target && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if heartbeatCount.Load() < target {
			t.Fatalf("UDP read loop stalled under control-path pressure at batch %d: processed=%d, want %d", b, heartbeatCount.Load(), target)
		}
	}

	// While WriteTo is STILL blocked and controlCh is saturated, media on BOTH
	// sess1 and sess2 must reach onFrame immediately.
	m1, err := protocol.EncodeC2SMediaPacket(sess1.ID, seq, false, nil, defaultTestMediaHeader(testMicChannelType, 10), []byte("sess1-media"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client1.Write(m1); err != nil {
		t.Fatal(err)
	}
	m2, err := protocol.EncodeC2SMediaPacket(sess2.ID, 3, false, nil, defaultTestMediaHeader(testMicChannelType, 20), []byte("sess2-media"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Write(m2); err != nil {
		t.Fatal(err)
	}

	got1, got2 := false, false
	deadline := time.After(2 * time.Second)
	for !got1 || !got2 {
		select {
		case f := <-frames:
			if f.UserID == 42 && bytes.Equal(f.Payload, []byte("sess1-media")) {
				got1 = true
			}
			if f.UserID == 43 && bytes.Equal(f.Payload, []byte("sess2-media")) {
				got2 = true
			}
		case <-deadline:
			t.Fatalf("media frames stalled while control worker was blocked: got1=%v got2=%v", got1, got2)
		}
	}

	// Unblock WriteTo and confirm Send and server shutdown complete cleanly.
	releaseWrite()
	select {
	case err := <-sendDone:
		if err != nil {
			t.Fatalf("blocked Send returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked Send did not complete after release")
	}
}
