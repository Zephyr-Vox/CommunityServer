package moderation_test

import (
	"context"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/moderation"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

// TestDeleteCancelsUpdatedMuteTimerAndLeavesNoZombie verifies that deleting a
// mute whose expiry was previously updated via duration_ms (generation >= 2)
// cancels the active DeadlineScheduler timer and deletes the runtime muteExpiry
// map entry.
func TestDeleteCancelsUpdatedMuteTimerAndLeavesNoZombie(t *testing.T) {
	ctx := context.Background()
	f, clock := newAtomicClockFixture(t, time.Now().UnixMilli())

	var fired atomic.Int32
	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		fired.Add(1)
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })
	f.service.SetDeadlineScheduler(scheduler)

	created, _, err := f.service.Create(ctx, f.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     f.memberID,
		Kind:       "text",
		DurationMS: int64Ptr(60_000),
	})
	if err != nil {
		t.Fatal(err)
	}
	muteID := f.muteID(t, created.ID)
	etag, err := realtime.NumericEntityETag("mute", muteID, 1)
	if err != nil {
		t.Fatal(err)
	}

	// Update expiry via relative duration_ms to bump generation to 2 with a
	// 350ms deadline so SQLite writes under -race finish well before it fires.
	clock.Store(time.Now().UnixMilli())
	if _, _, err := f.service.Update(ctx, f.adminID, muteID, etag, moderation.UpdateInput{
		DurationMS: int64Ptr(350),
	}); err != nil {
		t.Fatal(err)
	}
	schedule, exists := f.state.Current().MuteExpiry(muteID)
	if !exists || schedule.Generation != 2 {
		t.Fatalf("updated schedule = (%+v, %t), want gen 2", schedule, exists)
	}
	updatedETag, err := realtime.NumericEntityETag("mute", muteID, 2)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := f.service.Delete(ctx, f.adminID, muteID, updatedETag); err != nil {
		t.Fatal(err)
	}
	if zombie, stillExists := f.state.Current().MuteExpiry(muteID); stillExists {
		t.Fatalf("deleted mute retained zombie expiry entry: %+v", zombie)
	}
	time.Sleep(450 * time.Millisecond)
	if got := fired.Load(); got != 0 {
		t.Fatalf("cancelled gen-2 timer fired %d times, want 0", got)
	}
}

// TestClearExpiryCancelsTimerAndDisarmsSchedule verifies that converting a
// timed mute to permanent via clear_expiry cancels its scheduled timer and
// bumps the schedule generation with deadline=0 (preventing stale timer races),
// and that deleting the mute subsequently removes the map entry completely.
func TestClearExpiryCancelsTimerAndDisarmsSchedule(t *testing.T) {
	ctx := context.Background()
	f, clock := newAtomicClockFixture(t, time.Now().UnixMilli())

	var fired atomic.Int32
	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		fired.Add(1)
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })
	f.service.SetDeadlineScheduler(scheduler)

	// Refresh clock after fixture DB setup so the 350ms deadline is strictly in the future.
	clock.Store(time.Now().UnixMilli())
	created, _, err := f.service.Create(ctx, f.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     f.memberID,
		Kind:       "voice",
		DurationMS: int64Ptr(350),
	})
	if err != nil {
		t.Fatal(err)
	}
	muteID := f.muteID(t, created.ID)
	cleared, _, err := f.service.Update(ctx, f.adminID, muteID, created.ETag, moderation.UpdateInput{
		ClearExpiry: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.ExpiresAt != nil || cleared.Version != 2 {
		t.Fatalf("cleared mute = %+v", cleared)
	}
	sched, hasSched := f.state.Current().MuteExpiry(muteID)
	if !hasSched || sched.Generation != 2 || sched.Deadline != 0 {
		t.Fatalf("clear_expiry schedule = (%+v, %t), want gen=2 deadline=0", sched, hasSched)
	}
	time.Sleep(450 * time.Millisecond)
	if got := fired.Load(); got != 0 {
		t.Fatalf("cancelled timer after clear_expiry fired %d times, want 0", got)
	}
	if _, err := f.service.Delete(ctx, f.adminID, muteID, cleared.ETag); err != nil {
		t.Fatal(err)
	}
	if zombie, stillExists := f.state.Current().MuteExpiry(muteID); stillExists {
		t.Fatalf("deleted mute retained zombie expiry entry: %+v", zombie)
	}
}

// TestExpireEarlyWallClockRearmsTimer proves that if Expire runs before the
// store's wall clock reaches deadline, the timer is re-armed for the remaining
// store-clock delay instead of stranding the mute permanently.
func TestExpireEarlyWallClockRearmsTimer(t *testing.T) {
	ctx := context.Background()
	f, clock := newAtomicClockFixture(t, 1_000)

	var expired atomic.Bool
	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		if err := f.service.Expire(context.Background(), task.ID, task.Generation, task.Deadline); err != nil {
			t.Errorf("re-armed Expire failed: %v", err)
			return
		}
		if _, exists := f.state.Current().Mute(task.ID); !exists {
			expired.Store(true)
		}
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })
	f.service.SetDeadlineScheduler(scheduler)

	created, _, err := f.service.Create(ctx, f.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     f.memberID,
		Kind:       "voice",
		DurationMS: int64Ptr(50),
	})
	if err != nil {
		t.Fatal(err)
	}
	expiresAt := int64(1_050)
	if created.ExpiresAt == nil || *created.ExpiresAt != expiresAt {
		t.Fatalf("created expires_at = %v, want %d", created.ExpiresAt, expiresAt)
	}
	muteID := f.muteID(t, created.ID)
	schedule, ok := f.state.Current().MuteExpiry(muteID)
	if !ok {
		t.Fatal("missing mute expiry schedule")
	}

	// Simulate early monotonic firing while store clock is still 50ms behind deadline.
	if err := f.service.Expire(ctx, muteID, schedule.Generation, schedule.Deadline); err != nil {
		t.Fatalf("early Expire = %v", err)
	}
	if _, exists := f.state.Current().Mute(muteID); !exists {
		t.Fatal("mute expired before deadline")
	}

	// Advance store clock to deadline; the re-armed 50ms timer must expire it.
	clock.Store(expiresAt)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if expired.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("re-armed mute expiry timer did not expire the mute")
}

// TestRestoreExpiriesExpiresOverdueMutesSynchronously verifies that already-past
// mutes are expired directly during RestoreExpiries rather than bursting into
// the asynchronous timer queue, and emit moderation.updated + self.updated.
func TestRestoreExpiriesExpiresOverdueMutesSynchronously(t *testing.T) {
	ctx := context.Background()
	f, clock := newAtomicClockFixture(t, 1_000)

	past := int64(5_000)
	if _, err := f.stores.Mutes.Create(ctx, store.MuteInput{
		ScopeType: "server",
		UserID:    f.memberID,
		Kind:      "text",
		ExpiresAt: &past,
	}); err != nil {
		t.Fatal(err)
	}
	candidate, err := f.state.BuildPersistentCandidateFrom(ctx, f.stores)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}
	if len(f.state.Current().Mutes()) != 1 {
		t.Fatalf("mutes before restore = %d, want 1", len(f.state.Current().Mutes()))
	}

	clock.Store(10_000)
	if err := f.service.RestoreExpiries(ctx); err != nil {
		t.Fatalf("RestoreExpiries = %v", err)
	}
	if len(f.state.Current().Mutes()) != 0 {
		t.Fatalf("overdue mutes after RestoreExpiries = %d, want 0", len(f.state.Current().Mutes()))
	}
	assertModerationAndSelfEvents(t, f.publication, realtime.Scope{Type: "server"}, 1, f.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 0 {
			t.Fatalf("restored expiry self.updated active_mutes = %+v, want empty", self.ActiveMutes)
		}
	})
}

// TestDeleteConcurrentDurableReplayAfterRemoval proves that Delete does not
// short-circuit with 404 before entering runMutation's durable Lookup when a
// concurrent retry arrives right after the mute was already deleted.
func TestDeleteConcurrentDurableReplayAfterRemoval(t *testing.T) {
	ctx := context.Background()
	f, _ := newAtomicClockFixture(t, 1_000)

	signer, err := realtime.NewRequestIdentitySigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(f.stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	f.service.SetDurableIdempotency(durable)

	created, _, err := f.service.Create(ctx, f.adminID, moderation.CreateInput{
		Scope:  moderation.Scope{Type: "server"},
		UserID: f.memberID,
		Kind:   "text",
	})
	if err != nil {
		t.Fatal(err)
	}
	muteID := f.muteID(t, created.ID)
	etag, err := realtime.NumericEntityETag("mute", muteID, 1)
	if err != nil {
		t.Fatal(err)
	}

	identity, err := realtime.NewHTTPCommandIdentity(
		f.adminID,
		http.MethodDelete,
		"/api/v2/servers/:server_id/mutes/:id",
		[]realtime.CanonicalField{
			{Name: "server_id", Value: moderationTestServerID},
			{Name: "id", Value: created.ID},
		},
		[]realtime.CanonicalField{{Name: "If-Match", Value: etag}},
		struct{}{},
	)
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := realtime.NewHTTPMutationCommand(identity, "mute-delete-retry-key-01")
	if err != nil {
		t.Fatal(err)
	}
	cmdCtx := realtime.WithHTTPMutationCommand(ctx, cmd)

	if _, err := f.service.Delete(cmdCtx, f.adminID, muteID, etag); err != nil {
		t.Fatalf("first durable Delete = %v", err)
	}
	// Second Delete bypasses PrepareHTTPMutation (simulating an in-flight race
	// that passed PrepareHTTPMutation before the first Delete committed).
	stateCmd, err := f.service.Delete(cmdCtx, f.adminID, muteID, etag)
	if err != nil {
		t.Fatalf("concurrent durable Delete retry = %v, want replay", err)
	}
	if stateCmd.Replay == nil || stateCmd.Replay.Status != http.StatusNoContent {
		t.Fatalf("replay = %+v, want 204 replay", stateCmd.Replay)
	}
}

func newAtomicClockFixture(t *testing.T, initialNow int64) (fixture, *atomic.Int64) {
	t.Helper()
	ctx := context.Background()
	conn, err := store.Open(filepath.Join(t.TempDir(), "moderation-reg.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	clock := &atomic.Int64{}
	clock.Store(initialNow)
	stores := store.New(conn, idGen, clock.Load)
	if err := stores.SeedAndVerify(ctx); err != nil {
		t.Fatal(err)
	}
	owner, err := stores.Users.CreateUser(ctx, "owner", "hash", "Owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := stores.Users.CreateUser(ctx, "admin", "hash", "Admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	member, err := stores.Users.CreateUser(ctx, "member", "hash", "Member", nil)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stores.WithTx(tx).ActivateFirstOwner(ctx, owner.ID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, admin.ID, "admin", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, member.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	state, err := realtime.NewStateStoreWithEpoch(ctx, stores, moderationTestEpoch)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), clock.Load)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, idGen, func(err error) { t.Errorf("unexpected sequencer failure: %v", err) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sequencer.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	service := moderation.NewService(stores, &principalMutations{})
	service.SetStateMutationGate(realtime.NewMutationGate())
	service.SetStateCommandRuntime(state, sequencer)
	return fixture{stores: stores, service: service, state: state, publication: publication, ownerID: owner.ID, adminID: admin.ID, memberID: member.ID}, clock
}
