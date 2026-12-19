package channel_test

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
)

// TestLeaveVoiceFoldsPendingTombstoneIntoPublication proves that if the
// coordinator already removed voice authority (leaving a pending teardown
// tombstone) before LeaveVoiceWS executes, LeaveVoiceWS folds that teardown
// into its own StatePublication using the unified "expired" reason rather than
// leaving stale voice authority in StateStore.
func TestLeaveVoiceFoldsPendingTombstoneIntoPublication(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name:       "Temp Voice",
		Mode:       "voice",
		Temporary:  true,
		Visibility: "public",
		Capacity:   4,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, ch.ID)
	manager := protocol.NewManager(func() time.Time { return time.UnixMilli(1_000) })
	coordinator := realtime.NewConnectionCoordinator()
	res, err := coordinator.ReserveConnect(fixture.adminID, 1)
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := res.Activate(voiceJoinTransport{}, 100_000)
	if err != nil {
		t.Fatal(err)
	}
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)
	fixture.service.SetVoiceClock(func() int64 { return 1_000 })

	if _, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: channelID}); err != nil {
		t.Fatal(err)
	}
	authority, ok := coordinator.VoiceAuthority(fixture.adminID)
	if !ok {
		t.Fatal("missing active voice authority after join")
	}

	// Simulate UDP timeout clearing coordinator authority (creating a pending
	// tombstone with unified reason "expired") before any async voice observer
	// publishes to StateStore.
	if _, removed, err := coordinator.BeginVoiceDisconnectReason(authority, manager, "expired"); err != nil || !removed {
		t.Fatalf("BeginVoiceDisconnectReason = (%v, %v)", removed, err)
	}
	if _, _, hasTombstone := coordinator.PendingVoiceAuthorityTombstone(fixture.adminID); !hasTombstone {
		t.Fatal("expected pending voice tombstone before LeaveVoiceWS")
	}
	if _, stillInState := fixture.state.Current().VoiceAuthority(fixture.adminID); !stillInState {
		t.Fatal("expected stale StateStore voice authority before LeaveVoiceWS")
	}

	beforeEvents := len(fixture.publication.Capture().Events)
	cmdID, err := fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{
		VoiceSessionID: fmt.Sprintf("%x", authority.VoiceSessionID),
	})
	if err != nil || cmdID <= 0 {
		t.Fatalf("LeaveVoiceWS = (%d, %v)", cmdID, err)
	}
	if _, stillInState := fixture.state.Current().VoiceAuthority(fixture.adminID); stillInState {
		t.Fatal("LeaveVoiceWS left stale voice authority in StateStore")
	}
	if _, _, hasTombstone := coordinator.PendingVoiceAuthorityTombstone(fixture.adminID); hasTombstone {
		t.Fatal("LeaveVoiceWS did not clear folded pending tombstone")
	}
	if _, scheduled := fixture.state.Current().TemporaryExpiry(channelID); !scheduled {
		t.Fatal("LeaveVoiceWS did not arm temporary expiry for emptied channel")
	}
	afterEvents := fixture.publication.Capture().Events[beforeEvents:]
	if len(afterEvents) != 2 || afterEvents[0].EventType != "channel.member.left" || afterEvents[1].EventType != "voice.authority.updated" {
		t.Fatalf("folded tombstone events = %v, want [channel.member.left, voice.authority.updated]", eventTypes(afterEvents))
	}
	authPayload := decodeVoiceAuthorityEvent(t, afterEvents[1])
	if authPayload.Reason != "expired" || authPayload.Authority != nil {
		t.Fatalf("folded tombstone authority payload = %+v, want reason=expired authority=nil", authPayload)
	}
}

// TestExpireTemporaryEarlyWallClockRearmsTimer proves that if ExpireTemporary
// runs before the store's wall clock reaches deadline, it re-arms the timer for
// the remaining store-clock delay rather than stranding the temporary channel.
func TestExpireTemporaryEarlyWallClockRearmsTimer(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	// Create a temporary channel with the fixture's store clock, then set a
	// 50ms schedule so the re-armed delay is short and deterministic.
	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name:       "Early Fire Temp",
		Mode:       "voice",
		Temporary:  true,
		Visibility: "public",
		Capacity:   2,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, ch.ID)
	candidate, err := fixture.state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	shortDeadline := fixture.stores.Channels.Now() + 50
	schedule, err := candidate.ScheduleTemporaryExpiry(channelID, shortDeadline)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}

	var rearmed atomic.Int32
	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		if task.Kind == "temporary" && task.ID == channelID && task.Generation == schedule.Generation && task.Deadline == schedule.Deadline {
			rearmed.Add(1)
		}
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })
	fixture.service.SetDeadlineScheduler(scheduler)

	if err := fixture.service.ExpireTemporary(ctx, channelID, schedule.Generation, schedule.Deadline); err != nil {
		t.Fatalf("early ExpireTemporary = %v", err)
	}
	if _, exists := fixture.state.Current().Channel(channelID); !exists {
		t.Fatal("temporary channel deleted before wall-clock deadline")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if rearmed.Load() > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("early ExpireTemporary did not re-arm DeadlineScheduler")
}
