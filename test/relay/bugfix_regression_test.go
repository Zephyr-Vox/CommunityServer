package relay_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/relay"
)

// TestQueueRingWrapAroundAndCloseWakesAllWaiters verifies circular-ring FIFO
// correctness across multiple wrap-arounds and broadcast wakeup on Close.
func TestQueueRingWrapAroundAndCloseWakesAllWaiters(t *testing.T) {
	q := relay.NewQueue()
	source := relay.Source{UserID: 1}
	total := relay.MaxShardItems * 3
	for i := range total {
		hdr := testMediaHeader(1, uint16(i))
		if !q.Enqueue(0, relay.Frame{Source: source, Media: hdr, Payload: []byte{byte(i)}}) {
			t.Fatalf("Enqueue(%d) failed", i)
		}
		frame, ok := q.Pop(context.Background(), 0)
		if !ok || frame.Media != hdr || frame.Payload[0] != byte(i) {
			t.Fatalf("Pop(%d) = (%+v, %v)", i, frame, ok)
		}
	}

	var wg sync.WaitGroup
	var woke atomic.Int32
	for range 4 {
		wg.Go(func() {
			if _, ok := q.Pop(context.Background(), 1); !ok {
				woke.Add(1)
			}
		})
	}
	time.Sleep(20 * time.Millisecond)
	q.Close()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not wake all Pop waiters")
	}
	if woke.Load() != 4 {
		t.Fatalf("woke waiters = %d, want 4", woke.Load())
	}
}

// TestRelayMutedAndSoftLimitDropsDoNotDriveOverloadLoop verifies that policy
// drops (muted) and LoadController soft-limit drops are excluded from
// IntervalSample().Dropped so they cannot trigger self-throttling feedback.
func TestRelayMutedAndSoftLimitDropsDoNotDriveOverloadLoop(t *testing.T) {
	source := testSource()
	now := time.Unix(1_700_000_000, 0)
	var muted atomic.Bool
	muted.Store(true)
	sender := &relaySender{done: make(chan struct{})}
	r, err := relay.New(relay.Config{
		Sender:         sender,
		SourceResolver: func(int64) (relay.Source, bool) { return source, true },
		MembershipResolver: func(channelID int64) relay.MembershipSnapshot {
			return relay.MembershipSnapshot{ChannelID: channelID, Members: []relay.Recipient{{UserID: source.UserID, SessionID: source.SessionID}}}
		},
		MuteResolver:         func(relay.Source, uint8) bool { return muted.Load() },
		Gate:                 noopGate{},
		Capabilities:         testRegistry(t),
		GlobalPacketsPerSec:  10,
		SessionPacketsPerSec: 1,
		Now:                  func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(context.Background()) })

	// Burst 10 frames at the same instant: 1 passes soft limit (then gets muted),
	// remaining 9 hit DroppedSoftLimit.
	for i := range 10 {
		r.Handle(protocol.InboundFrame{
			UserID: source.UserID, SessionID: source.SessionID,
			Media: testMediaHeader(1, uint16(i+1)), TransportSeq: uint64(i + 1),
			Payload: []byte{1, 2, 3},
		})
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r.Snapshot().DroppedMuted >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	snap := r.Snapshot()
	if snap.DroppedMuted == 0 || snap.DroppedSoftLimit == 0 {
		t.Fatalf("expected muted and soft-limit drops, got %+v", snap)
	}
	interval := r.IntervalSample()
	if interval.Dropped != 0 {
		t.Fatalf("IntervalSample.Dropped = %d, want 0 (non-overload drops must not feed LoadController)", interval.Dropped)
	}
}

// TestRelayCloseDoesNotStealDoneError proves that calling Close after a worker
// panic preserves the error on the Start() done channel for the supervisor.
func TestRelayCloseDoesNotStealDoneError(t *testing.T) {
	source := testSource()
	panicked := make(chan struct{})
	r, err := relay.New(relay.Config{
		Sender:         &relaySender{done: make(chan struct{})},
		SourceResolver: func(int64) (relay.Source, bool) { return source, true },
		MembershipResolver: func(int64) relay.MembershipSnapshot {
			close(panicked)
			panic("boom")
		},
		MuteResolver:         func(relay.Source, uint8) bool { return false },
		Gate:                 noopGate{},
		Capabilities:         testRegistry(t),
		GlobalPacketsPerSec:  100,
		SessionPacketsPerSec: 100,
	})
	if err != nil {
		t.Fatal(err)
	}
	doneCh, err := r.Start(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r.Handle(protocol.InboundFrame{UserID: source.UserID, SessionID: source.SessionID, Media: testMediaHeader(1, 1), Payload: []byte{1}})

	select {
	case <-panicked:
	case <-time.After(time.Second):
		t.Fatal("relay worker did not process frame")
	}

	closeErr := r.Close(context.Background())
	if closeErr == nil {
		t.Fatal("Close() returned nil after worker panic")
	}
	select {
	case doneErr := <-doneCh:
		if doneErr == nil {
			t.Fatal("Start() done channel returned nil after Close()")
		}
	case <-time.After(time.Second):
		t.Fatal("Start() done channel blocked after Close()")
	}
}

// TestLoadControllerTickSkipsUnchangedOnUpdate verifies that steady idle ticks
// do not spuriously invoke onUpdate when soft limits did not change.
func TestLoadControllerTickSkipsUnchangedOnUpdate(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ctrl, err := relay.NewLoadController(relay.HardLimits{GlobalPacketsPerSec: 1000, SessionPacketsPerSec: 300}, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	var updates atomic.Int32
	ctrl.SetUpdateFunc(func(relay.SoftLimits) { updates.Add(1) })
	for range 5 {
		now = now.Add(time.Second)
		ctrl.Tick(relay.LoadInput{})
	}
	if got := updates.Load(); got != 0 {
		t.Fatalf("idle Tick onUpdate calls = %d, want 0", got)
	}
}
