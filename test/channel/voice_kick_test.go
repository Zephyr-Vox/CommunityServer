package channel_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
)

// TestVoiceKickScopedPermissionsRankAndErrors validates channel-scoped
// member.kick authorization, private-channel hiding, rank protection, and
// voice.not_in_channel boundaries without disturbing control connections.
func TestVoiceKickScopedPermissionsRankAndErrors(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	fixture.service.SetVoiceRuntime(manager, coordinator, true)

	// Create a second member and a custom channel moderator role.
	modUser, err := fixture.stores.Users.CreateUser(ctx, "chanmod", "hash", "ChanMod", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.stores.Roles.InsertBinding(ctx, modUser.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.stores.Roles.Create(ctx, "voice_mod", "Voice Moderator", 200); err != nil {
		t.Fatal(err)
	}

	// Create a public voice channel, a private voice channel, a second voice channel, and a text channel.
	voiceCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Kick Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	voiceID := mustID(t, voiceCh.ID)

	otherVoiceCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Other Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	otherVoiceID := mustID(t, otherVoiceCh.ID)

	privateCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Private Voice", Mode: "voice", Visibility: "private", Capacity: 4, Position: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	privateID := mustID(t, privateCh.ID)

	textCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "General Text", Mode: "text", Visibility: "public", Capacity: 1, Position: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	textID := mustID(t, textCh.ID)

	// Grant voice_mod channel-scoped member.kick on voiceID and bind modUser there.
	if _, err := fixture.stores.Roles.InsertBinding(ctx, modUser.ID, "voice_mod", "channel", nil, &voiceID); err != nil {
		t.Fatal(err)
	}
	cfgJSON, err := json.Marshal(map[string][]string{
		"owner":     {string(rbac.Wildcard)},
		"admin":     {string(rbac.PermChannelManage), string(rbac.PermMemberMute), string(rbac.PermMemberKick)},
		"voice_mod": {string(rbac.PermMemberKick)},
		"member":    {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.stores.Configs.PutChannel(ctx, voiceID, string(cfgJSON), 1, 1_000); err != nil {
		t.Fatal(err)
	}
	// Reload state to observe the new role, binding, and channel config.
	candidate, err := fixture.state.BuildPersistentCandidateFrom(ctx, fixture.stores)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}

	adminWS := activateTestWS(t, coordinator, fixture.adminID, 1, "admin-dev")
	memberWS := activateTestWS(t, coordinator, fixture.memberID, 2, "member-dev")
	modWS := activateTestWS(t, coordinator, modUser.ID, 3, "mod-dev")

	// Member joins otherVoiceID; admin joins voiceID; modUser joins voiceID.
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: otherVoiceID}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.JoinVoiceWS(ctx, adminWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.JoinVoiceWS(ctx, modWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatal(err)
	}

	// 1. Plain member lacks member.kick on voiceID -> ErrPermissionRequired.
	if _, err := fixture.service.KickVoiceMember(ctx, fixture.memberID, voiceID, modUser.ID); !errors.Is(err, channel.ErrPermissionRequired) {
		t.Fatalf("member kick = %v, want ErrPermissionRequired", err)
	}

	// 2. Invisible private channel hides existence behind ErrTargetNotFound.
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, privateID, fixture.memberID); !errors.Is(err, channel.ErrTargetNotFound) {
		t.Fatalf("invisible channel kick = %v, want ErrTargetNotFound", err)
	}

	// 3. Non-voice text channel -> ErrVoiceNotChannel.
	if _, err := fixture.service.KickVoiceMember(ctx, fixture.adminID, textID, fixture.memberID); !errors.Is(err, channel.ErrVoiceNotChannel) {
		t.Fatalf("text channel kick = %v, want ErrVoiceNotChannel", err)
	}

	// 4. Self-kick -> ErrVoiceKickSelf.
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, voiceID, modUser.ID); !errors.Is(err, channel.ErrVoiceKickSelf) {
		t.Fatalf("self kick = %v, want ErrVoiceKickSelf", err)
	}

	// 5. Missing target user -> ErrVoiceKickUserNotFound.
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, voiceID, 999999999); !errors.Is(err, channel.ErrVoiceKickUserNotFound) {
		t.Fatalf("missing user kick = %v, want ErrVoiceKickUserNotFound", err)
	}

	// 6. Rank protection: modUser (rank 200) cannot kick admin (rank 500+).
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, voiceID, fixture.adminID); !errors.Is(err, channel.ErrVoiceRankProtected) {
		t.Fatalf("lower-rank kick = %v, want ErrVoiceRankProtected", err)
	}

	// 7. Target in a different channel (otherVoiceID) must NOT be evicted when kicking from voiceID.
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, voiceID, fixture.memberID); !errors.Is(err, channel.ErrVoiceNotInChannel) {
		t.Fatalf("wrong-channel kick = %v, want ErrVoiceNotInChannel", err)
	}
	if auth, ok := coordinator.VoiceAuthority(fixture.memberID); !ok || auth.ChannelID != otherVoiceID {
		t.Fatalf("member voice authority unexpectedly altered: %+v, ok=%v", auth, ok)
	}

	// 8. Member moves into voiceID, and channel-scoped modUser kicks member.
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.KickVoiceMember(ctx, modUser.ID, voiceID, fixture.memberID); err != nil {
		t.Fatalf("channel-scoped kick failed: %v", err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.memberID); ok {
		t.Fatal("kicked member still holds VoiceAuthority")
	}
	if !coordinator.LeaseActive(memberWS, 1_000) {
		t.Fatal("kicked member WS lease was unexpectedly terminated")
	}

	// Verify channel.member.left strictly precedes voice.authority.updated(reason: "kicked").
	events := fixture.publication.Capture().Events
	if len(events) < 2 || events[len(events)-2].EventType != "channel.member.left" || events[len(events)-1].EventType != "voice.authority.updated" {
		t.Fatalf("kick event order = %v, want [channel.member.left, voice.authority.updated]", eventTypes(events[max(0, len(events)-2):]))
	}
	var authPayload struct {
		Authority any    `json:"authority"`
		Reason    string `json:"reason"`
	}
	if err := json.Unmarshal(events[len(events)-1].Data, &authPayload); err != nil {
		t.Fatal(err)
	}
	if authPayload.Authority != nil || authPayload.Reason != "kicked" {
		t.Fatalf("voice.authority.updated payload = %s", string(events[len(events)-1].Data))
	}

	// 9. Kicked member can immediately rejoin voiceID.
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatalf("immediate rejoin after kick failed: %v", err)
	}
}

// TestVoiceKickDetachedAndTemporaryExpiry verifies that kicking the last member
// (even while their WS is abnormally detached in grace) revokes UDP/authority
// and arms the temporary-channel empty expiry timer.
func TestVoiceKickDetachedAndTemporaryExpiry(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	coordinator.SetVoiceDetachGrace(5 * time.Second)
	fixture.service.SetVoiceRuntime(manager, coordinator, false)

	var armed atomic.Int32
	scheduler := realtime.NewDeadlineScheduler(func(task realtime.DeadlineTask) {
		if task.Kind == "temporary" {
			armed.Add(1)
		}
	})
	t.Cleanup(func() { _ = scheduler.Close(context.Background()) })
	fixture.service.SetDeadlineScheduler(scheduler)

	tempCh, _, err := fixture.service.CreateChannel(ctx, fixture.memberID, channel.CreateChannelInput{
		Name: "Temp Kick", Mode: "voice", Temporary: true, Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	tempID := mustID(t, tempCh.ID)

	memberWS := activateTestWS(t, coordinator, fixture.memberID, 10, "member-dev")
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: tempID}); err != nil {
		t.Fatal(err)
	}
	// Abnormal WS close puts member's voice session into detached grace.
	coordinator.BeginDisconnect(memberWS, 4008, "eof")
	auth, ok := coordinator.VoiceAuthority(fixture.memberID)
	if !ok || auth.State != realtime.VoiceAuthorityDetached {
		t.Fatalf("detached authority = %+v, ok=%v", auth, ok)
	}

	// Admin kicks detached member -> authority cleared and temporary expiry armed.
	if _, err := fixture.service.KickVoiceMember(ctx, fixture.adminID, tempID, fixture.memberID); err != nil {
		t.Fatalf("kick detached member = %v", err)
	}
	if _, ok := coordinator.VoiceAuthority(fixture.memberID); ok {
		t.Fatal("detached voice authority survived kick")
	}
	if _, scheduled := fixture.state.Current().TemporaryExpiry(tempID); !scheduled {
		t.Fatal("temporary channel empty expiry not scheduled in state after last member kicked")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && armed.Load() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if armed.Load() == 0 {
		t.Fatal("temporary channel expiry timer was not armed in scheduler")
	}
}

// TestVoiceKickHandlerHTTPEnvelopeAndIdempotency verifies route parameter
// validation, HTTP error code mappings, and durable idempotent replay on
// POST /api/v1/channels/:id/members/:user_id/kick.
func TestVoiceKickHandlerHTTPEnvelopeAndIdempotency(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	coordinator.SetVoiceDetachGrace(5 * time.Second)
	fixture.service.SetVoiceRuntime(manager, coordinator, false)

	voiceCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "HTTP Kick", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	voiceID := mustID(t, voiceCh.ID)
	memberWS := activateTestWS(t, coordinator, fixture.memberID, 20, "member-dev")
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatal(err)
	}

	app := newChannelEcho(fixture.service, fixture.adminID)
	app.POST("/api/v1/channels/:id/members/:user_id/kick", channel.KickVoiceMemberHandler(fixture.service))

	kickPath := "/api/v1/channels/" + voiceCh.ID + "/members/" + strconv.FormatInt(fixture.memberID, 10) + "/kick"

	// 1. First kick succeeds with 204 No Content and state checkpoint headers.
	req := httptest.NewRequest(http.MethodPost, kickPath, nil)
	req.Header.Set("Idempotency-Key", "http-kick-key-0001")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("kick HTTP status = %d, want 204, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Zephyr-State-Cursor") == "" {
		t.Fatal("missing X-Zephyr-State-Cursor on kick 204 response")
	}

	// 2. Member immediately rejoins; replaying the SAME Idempotency-Key returns cached 204 without kicking again!
	if _, err := fixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: voiceID}); err != nil {
		t.Fatal(err)
	}
	replayReq := httptest.NewRequest(http.MethodPost, kickPath, nil)
	replayReq.Header.Set("Idempotency-Key", "http-kick-key-0001")
	replayRec := httptest.NewRecorder()
	app.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusNoContent {
		t.Fatalf("replayed kick HTTP status = %d, want 204, body = %s", replayRec.Code, replayRec.Body.String())
	}
	if _, ok := coordinator.VoiceAuthority(fixture.memberID); !ok {
		t.Fatal("durable replay must not re-execute kick against rejoined session")
	}

	// 3. Reusing the same Idempotency-Key for a different channel returns 409 request.idempotency_mismatch.
	mismatchReq := httptest.NewRequest(http.MethodPost, "/api/v1/channels/9999/members/"+strconv.FormatInt(fixture.memberID, 10)+"/kick", nil)
	mismatchReq.Header.Set("Idempotency-Key", "http-kick-key-0001")
	mismatchRec := httptest.NewRecorder()
	app.ServeHTTP(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("mismatch status = %d, want 409, body = %s", mismatchRec.Code, mismatchRec.Body.String())
	}
	assertEnvelopeCode(t, mismatchRec, api.CodeIdempotencyMismatch)

	// 4. Fresh kick while member is NOT in channel -> 409 voice.not_in_channel.
	if _, err := fixture.service.KickVoiceMember(ctx, fixture.adminID, voiceID, fixture.memberID); err != nil {
		t.Fatal(err)
	}
	notInChReq := httptest.NewRequest(http.MethodPost, kickPath, nil)
	notInChReq.Header.Set("Idempotency-Key", "http-kick-key-0002")
	notInChRec := httptest.NewRecorder()
	app.ServeHTTP(notInChRec, notInChReq)
	if notInChRec.Code != http.StatusConflict {
		t.Fatalf("not in channel status = %d, want 409, body = %s", notInChRec.Code, notInChRec.Body.String())
	}
	assertEnvelopeCode(t, notInChRec, api.CodeVoiceNotInChannel)
}
