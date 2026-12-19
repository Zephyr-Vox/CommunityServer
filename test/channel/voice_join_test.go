package channel_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"strconv"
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

type voiceAuthorityEventPayload struct {
	Authority              *realtime.SnapshotVoiceAuthority `json:"authority"`
	PreviousVoiceSessionID *string                          `json:"previous_voice_session_id"`
	Reason                 string                           `json:"reason"`
}

func decodeVoiceAuthorityEvent(t *testing.T, event realtime.StateEvent) voiceAuthorityEventPayload {
	t.Helper()
	var payload voiceAuthorityEventPayload
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		t.Fatalf("unmarshal %s payload %s: %v", event.EventType, event.Data, err)
	}
	return payload
}

type voiceMemberLeftPayload struct {
	UserID    string `json:"user_id"`
	ChannelID string `json:"channel_id"`
}

func decodeVoiceMemberLeftEvent(t *testing.T, event realtime.StateEvent) voiceMemberLeftPayload {
	t.Helper()
	var payload voiceMemberLeftPayload
	if err := json.Unmarshal(event.Data, &payload); err != nil {
		t.Fatalf("unmarshal %s payload %s: %v", event.EventType, event.Data, err)
	}
	return payload
}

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

// TestVoiceJoinMoveLeaveAndEventOrdering verifies the Protocol v2 WS voice.join,
// idempotent rejoin, same-WS move (action: "moved", no key), voice.leave (with
// optional voice_session_id and mismatch guard), endpoint negotiation, and
// strict channel.member.* before voice.authority.updated ordering with unified
// reasons ("joined", "moved", "left").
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
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)
	ref := activateTestWS(t, coordinator, fixture.adminID, 1, "macbook-pro")

	// 1. Fresh join -> action: "created" with negotiated endpoint, max_payload, and encryption key.
	reply, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch1ID})
	if err != nil {
		t.Fatal(err)
	}
	if reply.CommandID <= 0 || reply.Action != "created" || reply.Key == "" || len(reply.VoiceSessionID) != 32 ||
		reply.ChannelID != ch1.ID || reply.Endpoint != testVoiceEndpoint || !reply.Encrypted || reply.MaxPayload != protocol.MaxPayload(true) {
		t.Fatalf("join reply = %+v", reply)
	}
	events := fixture.publication.Capture().Events
	if len(events) < 2 || events[len(events)-2].EventType != "channel.member.joined" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("join event order = %v, want [channel.member.joined, voice.authority.updated]", eventTypes(events[max(0, len(events)-2):]))
	}
	joinedAuth := decodeVoiceAuthorityEvent(t, events[len(events)-1])
	if joinedAuth.Reason != "joined" || joinedAuth.PreviousVoiceSessionID != nil || joinedAuth.Authority == nil || joinedAuth.Authority.VoiceSessionID != reply.VoiceSessionID {
		t.Fatalf("join authority payload = %+v", joinedAuth)
	}

	// 2. Idempotent rejoin to same channel -> action: "reused", no key, zero new events.
	beforeRejoin := len(events)
	rejoin, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch1ID})
	if err != nil {
		t.Fatal(err)
	}
	if rejoin.Action != "reused" || rejoin.Key != "" || rejoin.VoiceSessionID != reply.VoiceSessionID || rejoin.Endpoint != testVoiceEndpoint {
		t.Fatalf("rejoin reply = %+v", rejoin)
	}
	if got := len(fixture.publication.Capture().Events); got != beforeRejoin {
		t.Fatalf("idempotent rejoin emitted %d events, want 0", got-beforeRejoin)
	}

	// 3. Same-WS channel move -> action: "moved", same session ID, no key, reason: "moved".
	moved, err := fixture.service.JoinVoiceWS(ctx, ref, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: ch2ID})
	if err != nil {
		t.Fatal(err)
	}
	if moved.Action != "moved" || moved.Key != "" || moved.VoiceSessionID != reply.VoiceSessionID || moved.ChannelID != ch2.ID || moved.Endpoint != testVoiceEndpoint {
		t.Fatalf("move reply = %+v", moved)
	}
	events = fixture.publication.Capture().Events
	if len(events) < 3 || events[len(events)-3].EventType != "channel.member.left" || events[len(events)-2].EventType != "channel.member.joined" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("move event order = %v", eventTypes(events[max(0, len(events)-3):]))
	}
	leftPayload := decodeVoiceMemberLeftEvent(t, events[len(events)-3])
	if leftPayload.UserID != strconv.FormatInt(fixture.adminID, 10) || leftPayload.ChannelID != ch1.ID {
		t.Fatalf("move left payload = %+v", leftPayload)
	}
	movedAuth := decodeVoiceAuthorityEvent(t, events[len(events)-1])
	if movedAuth.Reason != "moved" || movedAuth.PreviousVoiceSessionID == nil || *movedAuth.PreviousVoiceSessionID != reply.VoiceSessionID || movedAuth.Authority == nil || movedAuth.Authority.ChannelID != ch2.ID {
		t.Fatalf("move authority payload = %+v", movedAuth)
	}

	// 4. Mismatched voice_session_id on voice.leave -> voice.session_stale.
	_, err = fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{VoiceSessionID: "00000000000000000000000000000001"})
	assertWSCode(t, err, api.CodeVoiceSessionStale)

	// 5. Voluntary leave omitting voice_session_id -> 0ms destroy, channel.member.left before voice.authority.updated ("left").
	cmdID, err := fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{})
	if err != nil || cmdID <= 0 {
		t.Fatalf("LeaveVoiceWS = (%d, %v)", cmdID, err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.adminID); ok {
		t.Fatal("leave did not clear authority")
	}
	events = fixture.publication.Capture().Events
	if len(events) < 2 || events[len(events)-2].EventType != "channel.member.left" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("leave event order = %v", eventTypes(events[max(0, len(events)-2):]))
	}
	leftAuth := decodeVoiceAuthorityEvent(t, events[len(events)-1])
	if leftAuth.Reason != "left" || leftAuth.Authority != nil || leftAuth.PreviousVoiceSessionID == nil || *leftAuth.PreviousVoiceSessionID != reply.VoiceSessionID {
		t.Fatalf("leave authority payload = %+v", leftAuth)
	}

	// 6. Idempotent second leave succeeds cleanly.
	if _, err := fixture.service.LeaveVoiceWS(ctx, ref, realtime.VoiceLeaveRequest{VoiceSessionID: reply.VoiceSessionID}); err != nil {
		t.Fatalf("second leave should be idempotent, got %v", err)
	}
}

// TestVoiceCrossDeviceTakeoverRequired verifies that joining from another
// device without force_new returns voice.takeover_required carrying
// details.{active_device_id, channel_id}, and succeeds with force_new emitting
// unified reason "replaced".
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
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)

	phoneRef := activateTestWS(t, coordinator, fixture.adminID, 1, "iphone-15")
	desktopRef := activateTestWS(t, coordinator, fixture.adminID, 2, "macbook-pro")

	phoneReply, err := fixture.service.JoinVoiceWS(ctx, phoneRef, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}

	// Desktop tries to join without force_new -> voice.takeover_required with Protocol v2 details.
	_, err = fixture.service.JoinVoiceWS(ctx, desktopRef, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	cmdErr := assertWSCode(t, err, api.CodeVoiceTakeoverRequired)
	details, _ := cmdErr.Details.(map[string]string)
	if details["active_device_id"] != "iphone-15" || details["channel_id"] != ch.ID {
		t.Fatalf("takeover details = %+v, want active_device_id=iphone-15 channel_id=%s", details, ch.ID)
	}

	// Desktop confirms takeover with force_new -> created + reason "replaced".
	desktopReply, err := fixture.service.JoinVoiceWS(ctx, desktopRef, "127.0.0.1", realtime.VoiceJoinRequest{
		ChannelID: chID,
		ForceNew:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if desktopReply.Action != "created" || desktopReply.VoiceSessionID == phoneReply.VoiceSessionID || desktopReply.Key == "" || desktopReply.Endpoint != testVoiceEndpoint {
		t.Fatalf("takeover reply = %+v", desktopReply)
	}
	events := fixture.publication.Capture().Events
	authEv := decodeVoiceAuthorityEvent(t, events[len(events)-1])
	if authEv.Reason != "replaced" || authEv.PreviousVoiceSessionID == nil || *authEv.PreviousVoiceSessionID != phoneReply.VoiceSessionID || authEv.Authority == nil || authEv.Authority.VoiceSessionID != desktopReply.VoiceSessionID {
		t.Fatalf("takeover authority payload = %+v", authEv)
	}
}

// TestVoiceDetachAttachAndSecurityRedlines verifies 15s detached grace (on v2
// close code 4004), seamless same-device voice.attach (zero channel.member.*
// events when unchanged, atomic channel.member.updated when reconciling mute/
// deafen), detach expiry -> voice.session_expired + folded "expired" reason,
// and 0ms channel-deletion revoke during detached grace -> "channel_deleted"
// & voice.session_revoked.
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
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)

	// 1. Join on WS1, abnormal disconnect (4004 eof) -> authority transitions to detached.
	ws1 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	joined, err := fixture.service.JoinVoiceWS(ctx, ws1, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	coordinator.BeginDisconnect(ws1, 4004, "eof")
	authDetached, ok := coordinator.VoiceAuthority(fixture.adminID)
	if !ok || authDetached.State != realtime.VoiceAuthorityDetached || authDetached.DetachExpiresAt <= 0 {
		t.Fatalf("after abnormal close authority = %+v, ok=%t", authDetached, ok)
	}

	// Cross-device attach must be rejected with voice.session_revoked.
	otherDeviceWS := activateTestWS(t, coordinator, fixture.adminID, 11, "phone")
	_, err = fixture.service.AttachVoiceWS(ctx, otherDeviceWS, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)

	// Same-device WS2 attaches seamlessly -> 0 channel.member.* events, negotiated endpoint returned.
	ws2 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	beforeCount := len(fixture.publication.Capture().Events)
	attached, err := fixture.service.AttachVoiceWS(ctx, ws2, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	if err != nil {
		t.Fatalf("AttachVoiceWS = %v", err)
	}
	if attached.VoiceSessionID != joined.VoiceSessionID || attached.ChannelID != ch.ID ||
		attached.Endpoint != testVoiceEndpoint || !attached.Encrypted || attached.MaxPayload != protocol.MaxPayload(true) {
		t.Fatalf("attach reply = %+v", attached)
	}
	afterEvents := fixture.publication.Capture().Events[beforeCount:]
	if len(afterEvents) != 1 || afterEvents[0].EventType != "voice.authority.updated" {
		t.Fatalf("attach must emit only voice.authority.updated, got %v", eventTypes(afterEvents))
	}
	if payload := decodeVoiceAuthorityEvent(t, afterEvents[0]); payload.Reason != "attached" {
		t.Fatalf("attach authority reason = %q, want attached", payload.Reason)
	}

	// Same-device detach + attach WITH atomic mute/deafen reconciliation emits channel.member.updated before voice.authority.updated.
	coordinator.BeginDisconnect(ws2, 4004, "eof")
	ws2b := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	beforeReconcile := len(fixture.publication.Capture().Events)
	reconciled, err := fixture.service.AttachVoiceWS(ctx, ws2b, realtime.VoiceAttachRequest{
		VoiceSessionID: joined.VoiceSessionID,
		SelfDeafened:   boolPtr(true),
	})
	if err != nil {
		t.Fatalf("AttachVoiceWS reconcile = %v", err)
	}
	if !reconciled.SelfMuted || !reconciled.SelfDeafened {
		t.Fatalf("reconciled attach reply = %+v, want self_muted=true self_deafened=true", reconciled)
	}
	reconcileEvents := fixture.publication.Capture().Events[beforeReconcile:]
	if len(reconcileEvents) != 2 || reconcileEvents[0].EventType != "channel.member.updated" || reconcileEvents[1].EventType != "voice.authority.updated" {
		t.Fatalf("reconcile attach events = %v, want [channel.member.updated, voice.authority.updated]", eventTypes(reconcileEvents))
	}
	updatedMember := decodeVoiceMembershipEvent(t, reconcileEvents[0])
	if !updatedMember.Muted || !updatedMember.Deafened {
		t.Fatalf("reconciled member event = %+v, want muted=true deafened=true", updatedMember)
	}

	// 2. Abnormal disconnect again and let detach timer expire -> voice.session_expired.
	coordinator.BeginDisconnect(ws2b, 4004, "eof")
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

	// Re-joining after detach expiry creates a fresh voice session.
	coordinator.SetVoiceDetachGrace(5 * time.Second)
	joined2, err := fixture.service.JoinVoiceWS(ctx, ws3, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	if joined2.Action != "created" || joined2.VoiceSessionID == joined.VoiceSessionID || joined2.Key == "" {
		t.Fatalf("rejoin after detach expiry reply = %+v", joined2)
	}

	// 3. Security redline: detach, then delete channel -> 0ms revoke with reason "channel_deleted" & voice.session_revoked.
	coordinator.BeginDisconnect(ws3, 4004, "eof")
	etag, err := realtime.NumericEntityETag("channel", chID, 1)
	if err != nil {
		t.Fatal(err)
	}
	beforeDelete := len(fixture.publication.Capture().Events)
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
	delEvents := fixture.publication.Capture().Events[beforeDelete:]
	if len(delEvents) < 2 || delEvents[0].EventType != "voice.authority.updated" || delEvents[1].EventType != "channel.deleted" {
		t.Fatalf("channel delete revoke events = %v, want [voice.authority.updated, channel.deleted]", eventTypes(delEvents))
	}
	if payload := decodeVoiceAuthorityEvent(t, delEvents[0]); payload.Reason != "channel_deleted" || payload.Authority != nil {
		t.Fatalf("channel delete revoke payload = %+v, want reason=channel_deleted", payload)
	}
	ws4 := activateTestWS(t, coordinator, fixture.adminID, 10, "laptop")
	_, err = fixture.service.AttachVoiceWS(ctx, ws4, realtime.VoiceAttachRequest{VoiceSessionID: joined2.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)
}

// TestVoiceAccessLostRevokesActiveOccupant verifies that revoking a member's
// channel ACL immediately tears down their active voice session with unified
// reason "access_lost", emitting channel.member.left strictly before
// voice.authority.updated and destroying the UDP session.
func TestVoiceAccessLostRevokesActiveOccupant(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Private Voice", Mode: "voice", Visibility: "private", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	chID := mustID(t, ch.ID)
	grant, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, chID, ch.ETag, channel.ChannelAccessInput{
		Principal: channel.AccessPrincipalInput{Type: "user", UserID: &fixture.memberID},
	})
	if err != nil {
		t.Fatal(err)
	}

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, false)

	memberWS := activateTestWS(t, coordinator, fixture.memberID, 20, "member-pc")
	joined, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	if joined.Encrypted || joined.Key != "" || joined.MaxPayload != protocol.MaxPayload(false) {
		t.Fatalf("plaintext voice join reply = %+v", joined)
	}

	beforeRevoke := len(fixture.publication.Capture().Events)
	if _, err := fixture.service.DeleteChannelAccess(ctx, fixture.adminID, chID, grant.Entry.ID, grant.ETag); err != nil {
		t.Fatal(err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.memberID); ok {
		t.Fatal("access loss did not clear member voice authority")
	}
	var sid [16]byte
	_, _ = hex.Decode(sid[:], []byte(joined.VoiceSessionID))
	if _, ok := manager.Get(sid); ok {
		t.Fatal("access loss did not destroy member UDP session")
	}
	revokeEvents := fixture.publication.Capture().Events[beforeRevoke:]
	if len(revokeEvents) < 2 || revokeEvents[0].EventType != "channel.member.left" || revokeEvents[1].EventType != "voice.authority.updated" {
		t.Fatalf("access_lost events = %v, want [channel.member.left, voice.authority.updated, ...]", eventTypes(revokeEvents))
	}
	authPayload := decodeVoiceAuthorityEvent(t, revokeEvents[1])
	if authPayload.Reason != "access_lost" || authPayload.Authority != nil || authPayload.PreviousVoiceSessionID == nil || *authPayload.PreviousVoiceSessionID != joined.VoiceSessionID {
		t.Fatalf("access_lost authority payload = %+v", authPayload)
	}
	_, err = fixture.service.AttachVoiceWS(ctx, memberWS, realtime.VoiceAttachRequest{VoiceSessionID: joined.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)
}

// TestVoiceNaturalUDPExpiryRejoinEmitsExpiredReason verifies that when a user's
// UDP session naturally exceeds SessionTTL while their WS remains active, a
// subsequent voice.join seamlessly allocates a new session and emits
// [channel.member.left, voice.authority.updated("expired"),
// channel.member.joined, voice.authority.updated("joined")].
func TestVoiceNaturalUDPExpiryRejoinEmitsExpiredReason(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	ch, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Voice Expiry", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	chID := mustID(t, ch.ID)

	nowMS := int64(10_000)
	manager := protocol.NewManager(func() time.Time { return time.UnixMilli(nowMS) })
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)
	fixture.service.SetVoiceClock(func() int64 { return nowMS })

	res, err := coordinator.ReserveConnectWithOptions(fixture.adminID, 42, "desktop", netip.Addr{}, [16]byte{})
	if err != nil {
		t.Fatal(err)
	}
	ws, _, err := res.Activate(voiceJoinTransport{}, nowMS+3_600_000)
	if err != nil {
		t.Fatal(err)
	}

	first, err := fixture.service.JoinVoiceWS(ctx, ws, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}

	// Advance clock past protocol.SessionTTL (90s) without UDP traffic.
	nowMS += protocol.SessionTTL.Milliseconds() + 5_000
	beforeRejoin := len(fixture.publication.Capture().Events)
	second, err := fixture.service.JoinVoiceWS(ctx, ws, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: chID})
	if err != nil {
		t.Fatal(err)
	}
	if second.Action != "created" || second.VoiceSessionID == first.VoiceSessionID || second.Key == "" {
		t.Fatalf("rejoin after natural UDP expiry = %+v", second)
	}
	events := fixture.publication.Capture().Events[beforeRejoin:]
	if len(events) != 4 ||
		events[0].EventType != "channel.member.left" ||
		events[1].EventType != "voice.authority.updated" ||
		events[2].EventType != "channel.member.joined" ||
		events[3].EventType != "voice.authority.updated" {
		t.Fatalf("natural UDP expiry rejoin events = %v, want [channel.member.left, voice.authority.updated, channel.member.joined, voice.authority.updated]", eventTypes(events))
	}
	expiredAuth := decodeVoiceAuthorityEvent(t, events[1])
	if expiredAuth.Reason != "expired" || expiredAuth.Authority != nil || expiredAuth.PreviousVoiceSessionID == nil || *expiredAuth.PreviousVoiceSessionID != first.VoiceSessionID {
		t.Fatalf("expired authority payload = %+v", expiredAuth)
	}
	joinedAuth := decodeVoiceAuthorityEvent(t, events[3])
	if joinedAuth.Reason != "joined" || joinedAuth.PreviousVoiceSessionID != nil || joinedAuth.Authority == nil || joinedAuth.Authority.VoiceSessionID != second.VoiceSessionID {
		t.Fatalf("joined authority payload = %+v", joinedAuth)
	}
}
