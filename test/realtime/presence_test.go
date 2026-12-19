package realtime_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/realtime"
)

// TestSetPresenceDoesNotDeadlockWithSequencedMutation proves that runtime
// SetPresence acquires its lease validator and mutation gate inside the
// sequencer's Acquire hook rather than before Submit, eliminating the AB-BA
// deadlock with sequenced HTTP commands.
func TestSetPresenceDoesNotDeadlockWithSequencedMutation(t *testing.T) {
	state := newLifecycleTestState(t)
	publication := newLifecycleTestPublication(t, state)
	sequencer := newWatchedSequencer(t, publication, func(err error) { t.Errorf("sequencer fatal: %v", err) })
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	var principalMu sync.Mutex
	var gateMu sync.Mutex
	gate := funcMutationAdmission(func(context.Context) (func(), error) {
		gateMu.Lock()
		return func() { gateMu.Unlock() }, nil
	})
	publisher.SetRuntimeMutationAdmission(gate)
	publisher.SetConnectionLeaseValidator(func(context.Context, realtime.ControlConnectionRef) (func(), error) {
		principalMu.Lock()
		return func() { principalMu.Unlock() }, nil
	})

	reservation, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := publisher.Activate(context.Background(), reservation, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 20 {
			status := "online"
			if i%2 == 1 {
				status = "dnd"
			}
			_, err := publisher.SetPresence(ctx, ref, status, nil)
			if err != nil && !errors.Is(err, realtime.ErrPresenceRateLimited) {
				t.Errorf("SetPresence(%d) = %v", i, err)
				return
			}
		}
	})
	wg.Go(func() {
		for i := range 20 {
			_, err := sequencer.Submit(ctx, realtime.PostCommitCommand{
				QueueBytes: 1,
				Acquire: func(commandCtx context.Context) (func(), error) {
					principalMu.Lock()
					releaseGate, err := gate.Acquire(commandCtx)
					if err != nil {
						principalMu.Unlock()
						return nil, err
					}
					return func() {
						releaseGate()
						principalMu.Unlock()
					}, nil
				},
				Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
					return realtime.CommandOutput{}, execution.MarkNoop()
				},
			})
			if err != nil {
				t.Errorf("Submit(%d) = %v", i, err)
				return
			}
		}
	})
	wg.Wait()
}

// TestOversizedPresenceActivityRejectedBeforePublication verifies that an
// oversized or HTML-expanding presence activity fails validation instead of
// triggering a post-commit ErrStateEventTooLarge sequencer crash.
func TestOversizedPresenceActivityRejectedBeforePublication(t *testing.T) {
	state := newLifecycleTestState(t)
	publication := newLifecycleTestPublication(t, state)
	fatal := make(chan error, 1)
	sequencer := newWatchedSequencer(t, publication, func(err error) { fatal <- err })
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	reservation, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := publisher.Activate(context.Background(), reservation, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	_, err = publisher.SetPresence(context.Background(), ref, "online", &realtime.PresenceActivity{
		Type:    "playing",
		Name:    strings.Repeat("<", 10_000),
		Privacy: "public",
	})
	if !errors.Is(err, realtime.ErrInvalidPresence) {
		t.Fatalf("oversized activity err = %v, want ErrInvalidPresence", err)
	}

	// Even a max-length HTML-heavy name must publish without crashing.
	_, err = publisher.SetPresence(context.Background(), ref, "online", &realtime.PresenceActivity{
		Type:    "playing",
		Name:    strings.Repeat("<", realtime.MaxPresenceActivityNameBytes),
		Privacy: "public",
	})
	if err != nil {
		t.Fatalf("max-length HTML-escaped activity err = %v", err)
	}

	select {
	case fatalErr := <-fatal:
		t.Fatalf("unexpected sequencer fatal: %v", fatalErr)
	case <-time.After(30 * time.Millisecond):
	}
}

// TestPresenceActivityTypeRestrictedToEnum verifies that activity types are
// restricted to the canonical v2 enum (`playing` / `listening`) and reject empty
// or unrecognized values before publication.
func TestPresenceActivityTypeRestrictedToEnum(t *testing.T) {
	state := newLifecycleTestState(t)
	publication := newLifecycleTestPublication(t, state)
	sequencer := newWatchedSequencer(t, publication, func(err error) {
		t.Errorf("unexpected sequencer fatal: %v", err)
	})
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	liveRes, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := publisher.Activate(context.Background(), liveRes, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	for _, validType := range []string{"playing", "listening"} {
		if _, err := publisher.SetPresence(context.Background(), ref, "online", &realtime.PresenceActivity{
			Type:    validType,
			Name:    "Activity " + validType,
			Privacy: "public",
		}); err != nil {
			t.Fatalf("valid activity type %q err = %v, want nil", validType, err)
		}
	}

	for _, invalidType := range []string{"", "streaming", "watching", "custom", "PLAYING", strings.Repeat("x", 65)} {
		if _, err := publisher.SetPresence(context.Background(), ref, "online", &realtime.PresenceActivity{
			Type:    invalidType,
			Name:    "InvalidActivity",
			Privacy: "public",
		}); !errors.Is(err, realtime.ErrInvalidPresence) {
			t.Fatalf("invalid activity type %q err = %v, want ErrInvalidPresence", invalidType, err)
		}
	}
}

// TestPresenceSetNotOverwrittenByDelayedInitialPresenceCoalesce proves that a
// queued or already-drained initial_presence coalesce command from OnSyncLive
// never overwrites a subsequent explicit presence.set (presenceSeq guard).
func TestPresenceSetNotOverwrittenByDelayedInitialPresenceCoalesce(t *testing.T) {
	state := newLifecycleTestState(t)
	publication := newLifecycleTestPublication(t, state)
	sequencer := newWatchedSequencer(t, publication, func(err error) { t.Errorf("sequencer fatal: %v", err) })
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	reservation, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := publisher.Activate(context.Background(), reservation, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	// Hold the single sequencer worker behind a barrier so OnSyncLive's 1ms
	// coalesce timer drains initial_presence into SubmitControlBatch BEFORE
	// SetPresence executes, forcing the stale onlineCommand to run after
	// presenceSeq has already been incremented.
	hold := newTestBarrier()
	t.Cleanup(hold.Release)
	blockerDone := make(chan error, 1)
	go func() {
		_, err := sequencer.Submit(context.Background(), realtime.PostCommitCommand{
			QueueBytes: 1,
			Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
				hold.Wait()
				return realtime.CommandOutput{}, execution.MarkNoop()
			},
		})
		blockerDone <- err
	}()
	hold.Await(t)

	// Queue explicit initial_presence ("afk") and let runOnlineBatches's 1ms
	// coalesce timer drain it into the sequencer's control queue.
	publisher.OnSyncLive(ref, &realtime.Presence{Status: "afk"})
	time.Sleep(15 * time.Millisecond)

	// Issue a newer presence.set ("dnd" + activity) while the drained
	// onlineCommand is still queued in the sequencer.
	wantActivity := &realtime.PresenceActivity{Type: "playing", Name: "Chess", Privacy: "public"}
	setDone := make(chan error, 1)
	go func() {
		_, err := publisher.SetPresence(context.Background(), ref, "dnd", wantActivity)
		setDone <- err
	}()
	waitForQueueDepth(t, sequencer, 1)

	hold.Release()
	if err := <-blockerDone; err != nil {
		t.Fatalf("blocker command = %v", err)
	}
	if err := <-setDone; err != nil {
		t.Fatalf("SetPresence = %v", err)
	}

	// Allow any additional background online batch cycles to settle.
	time.Sleep(20 * time.Millisecond)

	got := state.Current().Presence(1)
	if got.Status != "dnd" || got.Activity == nil || *got.Activity != *wantActivity {
		t.Fatalf("final presence = %+v, want dnd with %+v", got, wantActivity)
	}

	// Only one presence.updated event (for dnd) should exist; the stale
	// initial_presence ("afk") must have been suppressed as a no-op.
	capture := publication.Capture()
	presenceEvents := 0
	for _, ev := range capture.Events {
		if ev.EventType == "presence.updated" {
			presenceEvents++
		}
	}
	if presenceEvents != 1 {
		t.Fatalf("presence.updated event count = %d, want 1 (stale initial_presence must not emit)", presenceEvents)
	}
}

type funcMutationAdmission func(context.Context) (func(), error)

func (f funcMutationAdmission) Acquire(ctx context.Context) (func(), error) { return f(ctx) }
