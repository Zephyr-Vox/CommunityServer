package protocol_test

import (
	"net/netip"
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
	e.sendC2S(1, protocol.ChannelHeader{ChannelType: testMicChannelType}, nil)
	e.expectNoFrame(100 * time.Millisecond)

	e.sendC2S(2, protocol.ChannelHeader{ChannelType: testMicChannelType}, []byte("ok"))
	frame := e.waitFrame(time.Second)
	if frame.TransportSeq != 2 || string(frame.Payload) != "ok" {
		t.Fatalf("valid frame after empty media = %+v", frame)
	}
}
