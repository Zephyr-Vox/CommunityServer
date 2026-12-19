package channel_test

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

func boolPtr(v bool) *bool { return &v }

// decodeVoiceMembershipEvent decodes a flat Protocol v2 channel.member.joined
// or channel.member.updated event payload directly into SnapshotVoiceMembership.
func decodeVoiceMembershipEvent(t *testing.T, event realtime.StateEvent) realtime.SnapshotVoiceMembership {
	t.Helper()
	var membership realtime.SnapshotVoiceMembership
	if err := json.Unmarshal(event.Data, &membership); err != nil {
		t.Fatalf("unmarshal %s payload %s: %v", event.EventType, event.Data, err)
	}
	return membership
}

// TestVoiceStateInitialJoinToggleMoveAndGuards verifies Protocol v2 voice.join
// initial self_muted/self_deafened flags, deafened => muted normalization,
// partial-patch voice.state.set updates, voice_session_id stale check,
// idempotent no-ops, same-WS move preservation, and ownership guards.
func TestVoiceStateInitialJoinToggleMoveAndGuards(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	ch1, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice A", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch2, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice B", Mode: "voice", Visibility: "public", Capacity: 4, Position: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch1ID := mustID(t, ch1.ID)
	ch2ID := mustID(t, ch2.ID)

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)
	ref := activateTestWS(t, coordinator, fixture.adminID, 1, "desktop-a")
	otherRef := activateTestWS(t, coordinator, fixture.adminID, 2, "phone-b")

	// Calling voice.state.set before joining returns voice.not_in_channel.
	_, err = fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{SelfMuted: boolPtr(true)})
	assertWSCode(t, err, api.CodeVoiceNotInChannel)

	// Join with self_deafened=true, self_muted=false -> normalized to muted=true, deafened=true.
	joinReply, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID:    ch1ID,
		SelfMuted:    boolPtr(false),
		SelfDeafened: boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !joinReply.SelfMuted || !joinReply.SelfDeafened {
		t.Fatalf("join reply = %+v, want self_muted=true self_deafened=true", joinReply)
	}
	events := fixture.publication.Capture().Events
	joinedEv := events[len(events)-2]
	if joinedEv.EventType != "channel.member.joined" {
		t.Fatalf("event = %s, want channel.member.joined", joinedEv.EventType)
	}
	joined := decodeVoiceMembershipEvent(t, joinedEv)
	if !joined.Muted || !joined.Deafened {
		t.Fatalf("joined membership = %+v, want muted=true deafened=true", joined)
	}

	// Non-owner connection cannot mutate voice state.
	_, err = fixture.service.SetVoiceStateWS(ctx, otherRef, realtime.VoiceStateSetRequest{
		SelfMuted:    boolPtr(false),
		SelfDeafened: boolPtr(false),
	})
	assertWSCode(t, err, api.CodeVoiceNotInChannel)

	// Mismatched voice_session_id returns voice.session_stale.
	_, err = fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{
		VoiceSessionID: "00000000000000000000000000000001",
		SelfMuted:      boolPtr(false),
	})
	assertWSCode(t, err, api.CodeVoiceSessionStale)

	// Idempotent voice.state.set emits zero new events.
	beforeCount := len(fixture.publication.Capture().Events)
	reply, err := fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{
		VoiceSessionID: joinReply.VoiceSessionID,
		SelfMuted:      boolPtr(false),
		SelfDeafened:   boolPtr(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reply.SelfMuted || !reply.SelfDeafened {
		t.Fatalf("normalized reply = %+v, want self_muted=true self_deafened=true", reply)
	}
	if got := len(fixture.publication.Capture().Events); got != beforeCount {
		t.Fatalf("idempotent voice.state.set emitted %d events, want 0", got-beforeCount)
	}

	// Partial patch: omit self_muted, set self_deafened=false -> keeps self_muted=true, sets deafened=false.
	reply, err = fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{
		SelfDeafened: boolPtr(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reply.SelfMuted || reply.SelfDeafened {
		t.Fatalf("partial patch reply = %+v, want self_muted=true self_deafened=false", reply)
	}
	events = fixture.publication.Capture().Events
	if len(events) != beforeCount+1 || events[len(events)-1].EventType != "channel.member.updated" {
		t.Fatalf("events after undeafen = %v, want single channel.member.updated", eventTypes(events[beforeCount:]))
	}
	updated := decodeVoiceMembershipEvent(t, events[len(events)-1])
	if !updated.Muted || updated.Deafened {
		t.Fatalf("updated membership = %+v, want muted=true deafened=false", updated)
	}

	// Same-WS channel move omitting self_muted/self_deafened preserves current muted=true.
	if _, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID: ch2ID,
	}); err != nil {
		t.Fatal(err)
	}
	events = fixture.publication.Capture().Events
	movedJoin := decodeVoiceMembershipEvent(t, events[len(events)-2])
	if movedJoin.ChannelID != ch2.ID || !movedJoin.Muted || movedJoin.Deafened {
		t.Fatalf("moved membership = %+v, want channel=%s muted=true deafened=false", movedJoin, ch2.ID)
	}

	// Same-channel rejoin with explicit self_muted=false updates state and emits channel.member.updated before voice.authority.updated.
	beforeRejoin := len(events)
	if _, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID:    ch2ID,
		SelfMuted:    boolPtr(false),
		SelfDeafened: boolPtr(false),
	}); err != nil {
		t.Fatal(err)
	}
	afterRejoin := fixture.publication.Capture().Events[beforeRejoin:]
	if len(afterRejoin) < 2 || afterRejoin[0].EventType != "channel.member.updated" || afterRejoin[1].EventType != "voice.authority.updated" {
		t.Fatalf("rejoin state-change events = %v, want [channel.member.updated, voice.authority.updated]", eventTypes(afterRejoin))
	}
	unmuted := decodeVoiceMembershipEvent(t, afterRejoin[0])
	if unmuted.Muted || unmuted.Deafened {
		t.Fatalf("unmuted membership = %+v, want muted=false deafened=false", unmuted)
	}
}

// TestVoiceStateUsesEffectiveMuteConsistentlyWithSnapshots verifies that timed
// voice mutes are evaluated via EffectiveMute(nowMillis) rather than raw stored
// presence, so an expired (not yet swept) timed mute does not keep Muted=true.
func TestVoiceStateUsesEffectiveMuteConsistentlyWithSnapshots(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	var now atomic.Int64
	now.Store(10_000)

	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Moderated Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	chID := mustID(t, ch.ID)

	// Insert a timed voice mute expiring at 20_000ms and publish it into StateStore.
	expiresAt := int64(20_000)
	if _, err := fixture.stores.Mutes.Create(ctx, store.MuteInput{
		ScopeType: "channel",
		ChannelID: &chID,
		UserID:    fixture.memberID,
		Kind:      "voice",
		ExpiresAt: &expiresAt,
		CreatedBy: &fixture.adminID,
		Reason:    "timed mute",
	}); err != nil {
		t.Fatal(err)
	}
	candidate, err := fixture.state.BuildPersistentCandidate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}

	manager := protocol.NewManager(func() time.Time { return time.UnixMilli(now.Load()) })
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)
	fixture.service.SetVoiceClock(now.Load)

	// Before expiry (10_000 < 20_000): joining with self_muted=false projects Muted=true.
	memberWS := activateTestWS(t, coordinator, fixture.memberID, 30, "member-desktop")
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID: chID,
		SelfMuted: boolPtr(false),
	}); err != nil {
		t.Fatal(err)
	}
	events := fixture.publication.Capture().Events
	joinedBeforeExpiry := decodeVoiceMembershipEvent(t, events[len(events)-2])
	if !joinedBeforeExpiry.Muted {
		t.Fatalf("active timed voice mute should project muted=true, got %+v", joinedBeforeExpiry)
	}
	if !fixture.state.Current().EffectiveMute(fixture.memberID, chID, "voice", now.Load()) {
		t.Fatal("EffectiveMute should be true before expiry")
	}

	// Advance clock past expiry (25_000 > 20_000) while stored mute row still exists:
	// EffectiveMute is false, matching snapshot projection.
	now.Store(25_000)
	if fixture.state.Current().EffectiveMute(fixture.memberID, chID, "voice", now.Load()) {
		t.Fatal("EffectiveMute should be false after expiry")
	}
	if _, err := fixture.service.LeaveVoiceWS(ctx, memberWS, realtime.VoiceLeaveRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID: chID,
		SelfMuted: boolPtr(false),
	}); err != nil {
		t.Fatal(err)
	}
	events = fixture.publication.Capture().Events
	joinedAfterExpiry := decodeVoiceMembershipEvent(t, events[len(events)-2])
	if joinedAfterExpiry.Muted {
		t.Fatalf("expired timed voice mute must project muted=false, got %+v", joinedAfterExpiry)
	}
}
