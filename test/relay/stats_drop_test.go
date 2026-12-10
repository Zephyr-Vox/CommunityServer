package relay_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/relay"
)

// TestRelayOnSessionDropFiresOnSoftLimitAndOverload verifies that OnSessionDrop
// reports soft-limit and overload drops for voice.stats without firing on
// policy drops such as muted speakers.
func TestRelayOnSessionDropFiresOnSoftLimitAndOverload(t *testing.T) {
	source := testSource()
	now := time.Unix(1_700_000_000, 0)
	var sessionDrops atomic.Int32
	r, err := relay.New(relay.Config{
		Sender:         &relaySender{done: make(chan struct{})},
		SourceResolver: func(int64) (relay.Source, bool) { return source, true },
		MembershipResolver: func(channelID int64) relay.MembershipSnapshot {
			return relay.MembershipSnapshot{ChannelID: channelID, Members: []relay.Recipient{{UserID: source.UserID, SessionID: source.SessionID}}}
		},
		MuteResolver:         func(relay.Source, uint8) bool { return true },
		Gate:                 noopGate{},
		Capabilities:         testRegistry(t),
		GlobalPacketsPerSec:  10,
		SessionPacketsPerSec: 1,
		Now:                  func() time.Time { return now },
		OnSessionDrop: func(sessionID [16]byte, userID int64) {
			if sessionID == source.SessionID && userID == source.UserID {
				sessionDrops.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })

	// Soft admission grants burst = 2*SessionPacketsPerSec (2 tokens at SessionPacketsPerSec=1).
	// Frames 1..2 pass soft limit and are dropped by MuteResolver (must NOT fire OnSessionDrop).
	// Frames 3..5 hit soft limit (MUST fire OnSessionDrop 3 times).
	for i := range 5 {
		r.Handle(protocol.InboundFrame{
			UserID: source.UserID, SessionID: source.SessionID,
			ChannelType: 1, ChannelSeq: uint16(i + 1), TransportSeq: uint64(i + 1),
			Payload: []byte{1, 2},
		})
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && r.Snapshot().DroppedMuted < 2 {
		time.Sleep(5 * time.Millisecond)
	}
	if snap := r.Snapshot(); snap.DroppedMuted != 2 || snap.DroppedSoftLimit != 3 {
		t.Fatalf("unexpected relay counters: muted=%d soft_limit=%d, want 2 and 3", snap.DroppedMuted, snap.DroppedSoftLimit)
	}
	if got := sessionDrops.Load(); got != 3 {
		t.Fatalf("OnSessionDrop count = %d, want 3 (soft-limit only, excluding muted)", got)
	}
}
