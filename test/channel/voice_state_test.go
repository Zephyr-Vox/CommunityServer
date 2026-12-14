package channel_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
)

func boolPtr(v bool) *bool { return &v }

func decodeVoiceMembershipEvent(t *testing.T, event realtime.StateEvent) realtime.SnapshotVoiceMembership {
	t.Helper()
	var payload struct {
		Membership realtime.SnapshotVoiceMembership `json:"membership"`
	}
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		t.Fatalf("unmarshal %s payload: %v", event.EventType, err)
	}
	return payload.Membership
}

// TestVoiceStateInitialJoinToggleMoveAndGuards verifies voice.join initial
// self_muted/self_deafened flags, deafened => muted normalization,
// voice.state.set updates, idempotent no-ops, same-WS move preservation, and
// ownership guards.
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
	fixture.service.SetVoiceRuntime(manager, coordinator, true)
	ref := activateTestWS(t, coordinator, fixture.adminID, 1, "desktop-a")
	otherRef := activateTestWS(t, coordinator, fixture.adminID, 2, "phone-b")

	// Calling voice.state.set before joining returns voice.not_in_channel.
	_, err = fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{SelfMuted: true})
	assertWSCode(t, err, api.CodeVoiceNotInChannel)

	// Join with self_deafened=true, self_muted=false -> normalized to muted=true, deafened=true.
	if _, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID:    ch1ID,
		SelfMuted:    boolPtr(false),
		SelfDeafened: boolPtr(true),
	}); err != nil {
		t.Fatal(err)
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
	_, err = fixture.service.SetVoiceStateWS(ctx, otherRef, realtime.VoiceStateSetRequest{SelfMuted: false, SelfDeafened: false})
	assertWSCode(t, err, api.CodeVoiceNotInChannel)

	// Idempotent voice.state.set emits zero new events.
	beforeCount := len(fixture.publication.Capture().Events)
	reply, err := fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{
		SelfMuted:    false,
		SelfDeafened: true,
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

	// Undeafen while staying muted -> emits channel.member.updated with muted=true, deafened=false.
	reply, err = fixture.service.SetVoiceStateWS(ctx, ref, realtime.VoiceStateSetRequest{
		SelfMuted:    true,
		SelfDeafened: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reply.SelfMuted || reply.SelfDeafened {
		t.Fatalf("reply = %+v, want self_muted=true self_deafened=false", reply)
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
