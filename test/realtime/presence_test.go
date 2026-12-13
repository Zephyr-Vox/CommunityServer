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
// restricted to the canonical v1 enum (`playing` / `listening`) and reject empty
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

type funcMutationAdmission func(context.Context) (func(), error)

func (f funcMutationAdmission) Acquire(ctx context.Context) (func(), error) { return f(ctx) }
