package realtime_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// TestDirtySetOfflineBurstBeyond1024NeverFailsSequencer verifies that more than
// MaxControlTeardownQueueItems (1024) simultaneous last-connection disconnects
// coalesce in the dirty-set and drain cleanly without triggering sequencer.Fail.
func TestDirtySetOfflineBurstBeyond1024NeverFailsSequencer(t *testing.T) {
	const userCount = 1300
	users := make([]db.User, userCount)
	for i := range userCount {
		id := int64(i + 1)
		users[i] = db.User{ID: id, Username: fmt.Sprintf("u%d", id), Nickname: fmt.Sprintf("U%d", id)}
	}
	loader := &staticProjectionLoader{projection: &store.StateProjection{Users: users}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	fatal := make(chan error, 1)
	sequencer := newWatchedSequencer(t, publication, func(err error) { fatal <- err })
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	// Activate all users directly on coordinator and mark them online in state.
	refs := make([]realtime.ControlConnectionRef, userCount)
	cand, err := state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	for i := range userCount {
		userID := int64(i + 1)
		res, err := coordinator.ReserveConnect(userID, userID)
		if err != nil {
			t.Fatal(err)
		}
		ref, _, err := res.Activate(lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
		if err != nil {
			t.Fatal(err)
		}
		refs[i] = ref
		if err := cand.SetPresence(userID, realtime.Presence{Status: "online"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := publication.Commit(realtime.PublicationRequest{Candidate: cand}); err != nil {
		t.Fatal(err)
	}

	// Disconnect all 1,300 users simultaneously (> 1024 queue cap).
	for _, ref := range refs {
		if !coordinator.BeginDisconnect(ref, 1000, "network_flap") {
			t.Fatalf("BeginDisconnect failed for user %d", ref.UserID)
		}
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-fatal:
			t.Fatalf("offline burst triggered sequencer fatal: %v", err)
		default:
		}
		ver := state.Current()
		allOffline := true
		for i := range userCount {
			if ver.Presence(int64(i+1)).Status != "offline" {
				allOffline = false
				break
			}
		}
		if allOffline {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("1300 simultaneous disconnects did not all converge to offline")
}

// TestDeadlineSchedulerBurstBeyond1024DrainsSequentially proves that >1024
// simultaneous due timers execute sequentially (max concurrency == 1) through
// the single scheduler pump instead of spawning 1024+ concurrent goroutines.
func TestDeadlineSchedulerBurstBeyond1024DrainsSequentially(t *testing.T) {
	const total = 1200
	var active atomic.Int32
	var maxActive atomic.Int32
	var doneCount atomic.Int32

	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		doneCount.Add(1)
		active.Add(-1)
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })

	past := time.Now().Add(-time.Second).UnixMilli()
	for i := range total {
		scheduler.Schedule(realtime.DeadlineTask{Kind: "mute", ID: int64(i + 1), Generation: 1, Deadline: past})
	}

	deadline := time.Now().Add(5 * time.Second)
	for doneCount.Load() < total && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if doneCount.Load() != total {
		t.Fatalf("completed deadlines = %d, want %d", doneCount.Load(), total)
	}
	if got := maxActive.Load(); got != 1 {
		t.Fatalf("max concurrent deadline callbacks = %d, want 1", got)
	}
}
