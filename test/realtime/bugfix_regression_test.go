package realtime_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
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

// TestSlowVoiceOwnerDisconnectDoesNotDeadlockRelayGate proves that slow
// consumer disconnection runs after the sequencer releases command-scoped
// Acquire barriers (such as voiceRelayGates), preventing self-deadlock.
func TestSlowVoiceOwnerDisconnectDoesNotDeadlockRelayGate(t *testing.T) {
	state := newLifecycleTestState(t)
	signer, err := realtime.NewCursorSigner(state.Current().Checkpoint().StreamEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	bus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, bus)
	if err != nil {
		t.Fatal(err)
	}
	sequencer := newWatchedSequencer(t, publication, func(err error) { t.Errorf("sequencer fatal: %v", err) })
	coordinator := realtime.NewConnectionCoordinator()

	reservation, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := reservation.Activate(lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	manager := protocol.NewManager(time.Now)
	prepared, err := manager.Prepare(1, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := coordinator.StageVoiceReplacement(ref, nil, 10, prepared, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Apply(manager); err != nil {
		t.Fatal(err)
	}

	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	slow := newSyncConnectionRecorder(1, 1)
	if _, err := strategy.OnHello(slow, 1, snapshot.Cursor); err != nil {
		t.Fatal(err)
	}
	var resynced atomic.Bool
	slow.SetResyncHook(func(uint64, string, int) {
		coordinator.BeginDisconnect(ref, 4008, "slow_consumer")
		resynced.Store(true)
	})
	slow.SetReject(true)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(context.Context) (func(), error) {
			return coordinator.AcquireVoiceRelayGate(1), nil
		},
		Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			candidate, err := state.BuildRuntimeCandidate()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := candidate.SetPresence(1, realtime.Presence{Status: "dnd"}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				Events: []realtime.StateEventTemplate{{
					EventType:     "presence.updated",
					Scope:         realtime.Scope{Type: "server"},
					Data:          []byte(`{"user_id":"1","status":"dnd"}`),
					SubjectUserID: 1,
				}},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{}, execution.MarkRuntimeReady()
		},
	})
	if err != nil {
		t.Fatalf("sequenced publication with slow voice owner = %v", err)
	}
	if !resynced.Load() {
		t.Fatal("slow voice owner resync hook did not run after barrier release")
	}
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
		Type:    strings.Repeat("<", realtime.MaxPresenceActivityTypeBytes),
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

// TestActivateAndSetPresenceDisconnectRacesDoNotFailSequencer proves that normal
// disconnect/revocation races during CommitRuntime return client errors without
// declaring the sequencer subsystem failed.
func TestActivateAndSetPresenceDisconnectRacesDoNotFailSequencer(t *testing.T) {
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

	abortedRes, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	abortedRes.Abort()
	if _, _, err := publisher.Activate(context.Background(), abortedRes, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli()); !errors.Is(err, realtime.ErrConnectionNotOpening) {
		t.Fatalf("aborted Activate err = %v, want ErrConnectionNotOpening", err)
	}

	liveRes, err := coordinator.ReserveConnect(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := publisher.Activate(context.Background(), liveRes, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	coordinator.BeginDisconnect(ref, 1000, "closed")
	if _, err := publisher.SetPresence(context.Background(), ref, "dnd", nil); !errors.Is(err, realtime.ErrConnectionNotActive) {
		t.Fatalf("disconnected SetPresence err = %v, want ErrConnectionNotActive", err)
	}

	select {
	case fatalErr := <-fatal:
		t.Fatalf("normal disconnect race triggered sequencer fatal: %v", fatalErr)
	case <-time.After(30 * time.Millisecond):
	}
}

// TestReleaseUserPreservesVoiceTombstoneUntilCleared verifies that finishing
// disconnect on a user's last connection does not evict their pending voice
// teardown tombstone from the coordinator map.
func TestReleaseUserPreservesVoiceTombstoneUntilCleared(t *testing.T) {
	coordinator := realtime.NewConnectionCoordinator()
	reservation, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := reservation.Activate(lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	manager := protocol.NewManager(time.Now)
	prepared, err := manager.Prepare(1, "dev", false)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := coordinator.StageVoiceReplacement(ref, nil, 10, prepared, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	commit, err := stage.Apply(manager)
	if err != nil {
		t.Fatal(err)
	}

	if !coordinator.BeginDisconnect(ref, 1000, "eof") {
		t.Fatal("BeginDisconnect failed")
	}
	coordinator.FinishDisconnect(ref)

	tombstone, reason, ok := coordinator.PendingVoiceAuthorityTombstone(1)
	if !ok || tombstone != commit.Current || reason == "" {
		t.Fatalf("tombstone after FinishDisconnect = (%+v, %q, %v), want preserved %+v", tombstone, reason, ok, commit.Current)
	}
	coordinator.ClearPendingVoiceAuthorityTombstone(tombstone)
	if _, _, stillOK := coordinator.PendingVoiceAuthorityTombstone(1); stillOK {
		t.Fatal("tombstone remained after ClearPendingVoiceAuthorityTombstone")
	}
}

// TestConsumePublishLatencyAndCaptureVersion verifies that interval latency
// resets to zero when idle and CaptureVersion returns the current version.
func TestConsumePublishLatencyAndCaptureVersion(t *testing.T) {
	state := newLifecycleTestState(t)
	publication := newLifecycleTestPublication(t, state)
	candidate, err := state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	if err := candidate.SetPresence(1, realtime.Presence{Status: "online"}); err != nil {
		t.Fatal(err)
	}
	res, err := publication.Commit(realtime.PublicationRequest{Candidate: candidate})
	if err != nil {
		t.Fatal(err)
	}
	_ = publication.ConsumePublishLatency()
	if idle := publication.ConsumePublishLatency(); idle != 0 {
		t.Fatalf("second ConsumePublishLatency while idle = %v, want 0", idle)
	}
	if got := publication.CaptureVersion(); got != res.Version {
		t.Fatalf("CaptureVersion = %p, want %p", got, res.Version)
	}
}

type funcMutationAdmission func(context.Context) (func(), error)

func (f funcMutationAdmission) Acquire(ctx context.Context) (func(), error) { return f(ctx) }
