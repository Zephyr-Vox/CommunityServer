package channel_test

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/realtime"
)

type voiceJoinTransport struct{}

func (voiceJoinTransport) RequestClose(int, string) {}
func (voiceJoinTransport) ForceClose()              {}

func activateTestWS(t *testing.T, coordinator *realtime.ConnectionCoordinator, userID, loginSessionID int64, deviceID string) realtime.ControlConnectionRef {
	t.Helper()
	res, err := coordinator.ReserveConnectWithOptions(userID, loginSessionID, deviceID, netip.Addr{}, [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	ref, _, err := res.Activate(voiceJoinTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func assertWSCode(t *testing.T, err error, wantCode string) *realtime.WSCommandError {
	t.Helper()
	cmdErr, ok := errors.AsType[*realtime.WSCommandError](err)
	if !ok {
		t.Fatalf("err = %v (%T), want *realtime.WSCommandError(%s)", err, err, wantCode)
	}
	if cmdErr.Code != wantCode {
		t.Fatalf("WSCommandError.Code = %q, want %q (msg=%q)", cmdErr.Code, wantCode, cmdErr.Message)
	}
	return cmdErr
}

// TestVoiceJoinMoveLeaveAndEventOrdering verifies the full v1 WS voice.join,
// idempotent rejoin, same-WS move (reused, no key), and voice.leave lifecycle,
// including strict channel.member.* before voice.authority.updated ordering.
func TestVoiceJoinMoveLeaveAndEventOrdering(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	ch1, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice 1", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch2, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice 2", Mode: "voice", Visibility: "public", Capacity: 4, Position: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ch1ID := mustID(t, ch1.ID)
	ch2ID := mustID(t, ch2.ID)

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, true)
	ref := activateTestWS(t, coordinator, fixture.adminID, 1, "macbook-pro")

	// 1. Fresh join -> action: "created" with encryption key.
	reply, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch1ID})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Action != "created" || reply.Key == "" || len(reply.VoiceSessionID) != 32 || reply.ChannelID != ch1.ID {
		t.Fatalf("join reply = %+v", reply)
	}
	events := fixture.publication.Capture().Events
	if len(events) < 2 || events[len(events)-2].EventType != "channel.member.joined" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("join event order = %v, want [channel.member.joined, voice.authority.updated]", eventTypes(events[max(0, len(events)-2):]))
	}

	// 2. Idempotent rejoin to same channel -> action: "reused", no key.
	rejoin, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch1ID})
	if err != nil {
		t.Fatal(err)
	}
	if rejoin.Action != "reused" || rejoin.Key != "" || rejoin.VoiceSessionID != reply.VoiceSessionID {
		t.Fatalf("rejoin reply = %+v", rejoin)
	}

	// 3. Same-WS channel move -> action: "reused", same session ID, no key.
	moved, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch2ID})
	if err != nil {
		t.Fatal(err)
	}
	if moved.Action != "reused" || moved.Key != "" || moved.VoiceSessionID != reply.VoiceSessionID || moved.ChannelID != ch2.ID {
		t.Fatalf("move reply = %+v", moved)
	}
	events = fixture.publication.Capture().Events
	if len(events) < 3 || events[len(events)-3].EventType != "channel.member.left" || events[len(events)-2].EventType != "channel.member.joined" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("move event order = %v", eventTypes(events[max(0, len(events)-3):]))
	}

	// 4. Voluntary leave -> 0ms destroy, channel.member.left before voice.authority.updated.
	if err := fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{VoiceSessionID: reply.VoiceSessionID}); err != nil {
		t.Fatal(err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.adminID); ok {
		t.Fatal("leave did not clear authority")
	}
	events = fixture.publication.Capture().Events
	if len(events) < 2 || events[len(events)-2].EventType != "channel.member.left" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("leave event order = %v", eventTypes(events[max(0, len(events)-2):]))
	}

	// 5. Idempotent second leave succeeds cleanly.
	if err := fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{VoiceSessionID: reply.VoiceSessionID}); err != nil {
		t.Fatalf("second leave should be idempotent, got %v", err)
	}
}

// TestVoiceCrossDeviceTakeoverRequired verifies that joining from another
// device without force_new returns voice.takeover_required carrying the active
// device_id, channel_id, and voice_session_id, and succeeds with force_new.
func TestVoiceCrossDeviceTakeoverRequired(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	chID := mustID(t, ch.ID)

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, true)

	phoneRef := activateTestWS(t, coordinator, fixture.adminID, 1, "iphone-15")
	desktopRef := activateTestWS(t, coordinator, fixture.adminID, 2, "macbook-pro")

	phoneReply, err := fixture.service.JoinVoiceWS(ctx, phoneRef, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}

	// Desktop tries to join without force_new -> voice.takeover_required.
	_, err = fixture.service.JoinVoiceWS(ctx, desktopRef, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	cmdErr := assertWSCode(t, err, api.CodeVoiceTakeoverRequired)
	data, _ := cmdErr.Data.(map[string]string)
	if data["device_id"] != "iphone-15" || data["channel_id"] != ch.ID || data["voice_session_id"] != phoneReply.VoiceSessionID {
		t.Fatalf("takeover data = %+v", data)
	}

	// Desktop confirms takeover with force_new + expected_voice_session_id -> created!
	desktopReply, err := fixture.service.JoinVoiceWS(ctx, desktopRef, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID:              chID,
		ExpectedVoiceSessionID: phoneReply.VoiceSessionID,
		ForceNew:               true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if desktopReply.Action != "created" || desktopReply.VoiceSessionID == phoneReply.VoiceSessionID || desktopReply.Key == "" {
		t.Fatalf("takeover reply = %+v", desktopReply)
	}
}

// TestVoiceDetachAttachAndSecurityRedlines verifies 15s detached grace,
// seamless same-device voice.attach (zero channel.member.* events), detach
// expiry -> voice.session_expired, and 0ms channel-deletion revoke during
// detached grace -> voice.session_revoked.
func TestVoiceDetachAttachAndSecurityRedlines(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	chID := mustID(t, ch.ID)

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	coordinator.SetVoiceDetachGrace(250 * time.Millisecond)
	fixture.service.SetVoiceRuntime(manager, coordinator, true)

	// 1. Join on WS1, abnormal disconnect -> authority transitions to detached.
	ws1 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	joined, err := fixture.service.JoinVoiceWS(ctx, ws1, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	coordinator.BeginDisconnect(ws1, 4008, "eof")
	authDetached, ok := coordinator.VoiceAuthority(fixture.adminID)
	if !ok || authDetached.State != realtime.VoiceAuthorityDetached || authDetached.DetachExpiresAt <= 0 {
		t.Fatalf("after abnormal close authority = %+v, ok=%t", authDetached, ok)
	}

	// Cross-device attach must be rejected!
	otherDeviceWS := activateTestWS(t, coordinator, fixture.adminID, 11, "phone")
	_, err = fixture.service.AttachVoiceWS(ctx, otherDeviceWS, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)

	// Same-device WS2 attaches seamlessly -> 0 channel.member.* events!
	ws2 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	beforeCount := len(fixture.publication.Capture().Events)
	attached, err := fixture.service.AttachVoiceWS(ctx, ws2, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	if err != nil {
		t.Fatalf("AttachVoiceWS = %v", err)
	}
	if attached.VoiceSessionID != joined.VoiceSessionID || attached.ChannelID != ch.ID {
		t.Fatalf("attach reply = %+v", attached)
	}
	afterEvents := fixture.publication.Capture().Events[beforeCount:]
	if len(afterEvents) != 1 || afterEvents[0].EventType != "voice.authority.updated" {
		t.Fatalf("attach must emit only voice.authority.updated, got %v", eventTypes(afterEvents))
	}

	// 2. Abnormal disconnect again and let detach timer expire -> voice.session_expired.
	coordinator.BeginDisconnect(ws2, 4008, "eof")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if _, ok := coordinator.VoiceAuthority(fixture.adminID); !ok {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.adminID); ok {
		t.Fatal("detached voice authority did not expire")
	}
	ws3 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	_, err = fixture.service.AttachVoiceWS(ctx, ws3, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionExpired)

	// 3. Security redline: join, detach, then delete channel -> 0ms revoke & voice.session_revoked.
	coordinator.SetVoiceDetachGrace(5 * time.Second)
	joined2, err := fixture.service.JoinVoiceWS(ctx, ws3, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	coordinator.BeginDisconnect(ws3, 4008, "eof")
	etag, err := realtime.NumericEntityETag("channel", chID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.DeleteChannel(ctx, fixture.adminID, chID, etag); err != nil {
		t.Fatal(err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.adminID); ok {
		t.Fatal("channel deletion did not 0ms-revoke detached voice authority")
	}
	var sid [16]byte
	_, _ = hex.Decode(sid[:], []byte(joined2.VoiceSessionID))
	if _, ok := manager.Get(sid); ok {
		t.Fatal("channel deletion did not 0ms-destroy detached UDP session")
	}
	ws4 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	_, err = fixture.service.AttachVoiceWS(ctx, ws4, realtime.VoiceAttachRequest{VoiceSessionID: joined2.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)
}
