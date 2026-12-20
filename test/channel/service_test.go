package channel_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/channel"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/validation"
)

const (
	testEpoch    = "00112233445566778899aabbccddeeff"
	testServerID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
)

var testVoiceEndpoint = realtime.VoiceEndpoint{Host: "127.0.0.1", Port: 9000}

// TestCreateCommandsPublishCanonicalSnapshots verifies that private creation
// adds creator ACLs in the same transaction and event data comes from the
// candidate selected for publication.
func TestCreateCommandsPublishCanonicalSnapshots(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	group, stateCmd, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Private",
		Position:   2,
		Visibility: "private",
	})
	if err != nil {
		t.Fatal(err)
	}
	if stateCmd.CommandID <= 0 || group.Version != 1 || group.ETag == "" {
		t.Fatalf("created group = %+v, cmd = %+v", group, stateCmd)
	}
	groupID := mustID(t, group.ID)
	if !fixture.visibility.CanSeeGroup(fixture.adminID, groupID, fixture.state.Current()) {
		t.Fatal("private group creator lost visibility")
	}
	assertLastCanonicalEvent(t, fixture.publication, "group.created", realtime.Scope{Type: "group", ID: groupID}, group)

	channelSnapshot, stateCmd, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID:    &groupID,
		Name:       "Private Voice",
		Mode:       "voice",
		Temporary:  false,
		Visibility: "private",
		Capacity:   8,
		Position:   3,
		Pinned:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if stateCmd.CommandID <= 0 || channelSnapshot.Version != 1 || channelSnapshot.ETag == "" {
		t.Fatalf("created channel = %+v, cmd = %+v", channelSnapshot, stateCmd)
	}
	channelID := mustID(t, channelSnapshot.ID)
	if !fixture.visibility.CanAccessChannel(fixture.adminID, channelID, fixture.state.Current()) {
		t.Fatal("private channel creator lost visibility")
	}
	assertLastCanonicalEvent(t, fixture.publication, "channel.created", realtime.Scope{Type: "channel", ID: channelID}, channelSnapshot)
}

// TestTemporaryCreateUsesDistinctPermissionAndCreatorLimit verifies that the
// member default grant can create only voice temporary channels and stops at
// the five-channel per-creator cap.
func TestTemporaryCreateUsesDistinctPermissionAndCreatorLimit(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	_, _, err := fixture.service.CreateChannel(ctx, fixture.memberID, channel.CreateChannelInput{
		Name:       "Permanent",
		Mode:       "text",
		Visibility: "public",
		Capacity:   1,
		Position:   1,
	})
	if !errors.Is(err, channel.ErrPermissionRequired) {
		t.Fatalf("permanent create error = %v, want scoped permission denial", err)
	}
	_, _, err = fixture.service.CreateChannel(ctx, fixture.memberID, channel.CreateChannelInput{
		Name:       "Invalid temporary",
		Mode:       "text",
		Temporary:  true,
		Visibility: "public",
		Capacity:   1,
		Position:   1,
	})
	if !errors.Is(err, channel.ErrTemporaryMode) {
		t.Fatalf("non-voice temporary create error = %v", err)
	}
	var firstTemporaryID int64
	for index := 0; index < 5; index++ {
		created, _, err := fixture.service.CreateChannel(ctx, fixture.memberID, channel.CreateChannelInput{
			Name:       "Temporary " + strconv.Itoa(index),
			Mode:       "voice",
			Temporary:  true,
			Visibility: "public",
			Capacity:   1,
			Position:   int64(index),
		})
		if err != nil {
			t.Fatalf("temporary create %d: %v", index, err)
		}
		if index == 0 {
			firstTemporaryID = mustID(t, created.ID)
		}
	}
	schedule, exists := fixture.state.Current().TemporaryExpiry(firstTemporaryID)
	if !exists || schedule.Generation != 1 || schedule.Deadline != 31_000 {
		t.Fatalf("temporary schedule = %+v, exists=%t", schedule, exists)
	}
	_, _, err = fixture.service.CreateChannel(ctx, fixture.memberID, channel.CreateChannelInput{
		Name:       "Sixth temporary",
		Mode:       "voice",
		Temporary:  true,
		Visibility: "public",
		Capacity:   1,
		Position:   6,
	})
	if !errors.Is(err, channel.ErrResourceLimit) {
		t.Fatalf("sixth temporary create error = %v, want resource limit", err)
	}
}

// TestGroupAndChannelReadsAndMutations verifies immutable read visibility,
// strict ETag preconditions, integer versions, canonical update/delete events,
// and the empty group restriction on the Protocol v2 control-plane surface.
func TestGroupAndChannelReadsAndMutations(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	privateGroup, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Private",
		Position:   1,
		Visibility: "private",
	})
	if err != nil {
		t.Fatal(err)
	}
	privateGroupID := mustID(t, privateGroup.ID)
	if _, _, err := fixture.service.GetGroup(fixture.memberID, privateGroupID); !errors.Is(err, channel.ErrTargetNotFound) {
		t.Fatalf("member private group read = %v, want target not found", err)
	}
	_, groupETag, err := fixture.service.GetGroup(fixture.adminID, privateGroupID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fixture.service.UpdateGroup(ctx, fixture.adminID, privateGroupID, `"group:1:1"`, channel.UpdateGroupInput{Name: stringPtr("Nope")}); !errors.Is(err, channel.ErrPreconditionFailed) {
		t.Fatalf("stale group patch = %v, want precondition failure", err)
	}
	updatedGroup, _, err := fixture.service.UpdateGroup(ctx, fixture.adminID, privateGroupID, groupETag, channel.UpdateGroupInput{Name: stringPtr("Renamed")})
	if err != nil {
		t.Fatal(err)
	}
	if updatedGroup.Name != "Renamed" || updatedGroup.Version != 2 {
		t.Fatalf("updated group = %+v", updatedGroup)
	}
	assertLastCanonicalEvent(t, fixture.publication, "group.updated", realtime.Scope{Type: "group", ID: privateGroupID}, updatedGroup)

	group, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Parent",
		Position:   2,
		Visibility: "public",
	})
	if err != nil {
		t.Fatal(err)
	}
	groupID := mustID(t, group.ID)
	channelSnapshot, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID:    &groupID,
		Name:       "Voice",
		Mode:       "voice",
		Visibility: "public",
		Capacity:   2,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, channelSnapshot.ID)
	_, groupETag, err = fixture.service.GetGroup(fixture.adminID, groupID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.DeleteGroup(ctx, fixture.adminID, groupID, groupETag); !errors.Is(err, channel.ErrGroupNotEmpty) {
		t.Fatalf("nonempty group delete = %v, want group-not-empty", err)
	}

	_, channelETag, err := fixture.service.GetChannel(fixture.adminID, channelID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.DeleteChannel(ctx, fixture.adminID, channelID, channelETag); err != nil {
		t.Fatal(err)
	}
	if _, exists := fixture.state.Current().Channel(channelID); exists {
		t.Fatal("deleted channel remains in StateStore")
	}
	assertDeletedEvent(t, fixture.publication, "channel.deleted", realtime.Scope{Type: "channel", ID: channelID}, channelID)

	emptyGroup, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Empty",
		Position:   3,
		Visibility: "public",
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyGroupID := mustID(t, emptyGroup.ID)
	_, groupETag, err = fixture.service.GetGroup(fixture.adminID, emptyGroupID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.DeleteGroup(ctx, fixture.adminID, emptyGroupID, groupETag); err != nil {
		t.Fatal(err)
	}
	if _, exists := fixture.state.Current().Group(emptyGroupID); exists {
		t.Fatal("deleted group remains in StateStore")
	}
	assertDeletedEvent(t, fixture.publication, "group.deleted", realtime.Scope{Type: "group", ID: emptyGroupID}, emptyGroupID)
}

// TestACLCommandsAdvanceEntityVersionsAndPreservePrivateParentGates verifies
// Protocol v2 ACL writes use the sequencer, emit consolidated access.updated
// events with ScopeDTO and integer Version, retain duplicate no-op behavior,
// and atomically grant private parent access under a single channel If-Match.
func TestACLCommandsAdvanceEntityVersionsAndPreservePrivateParentGates(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	group, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Private ACL",
		Position:   1,
		Visibility: "private",
	})
	if err != nil {
		t.Fatal(err)
	}
	groupID := mustID(t, group.ID)
	_, groupETag, err := fixture.service.GetGroup(fixture.adminID, groupID)
	if err != nil {
		t.Fatal(err)
	}
	beforeGEID := fixture.state.Current().Checkpoint().GEID
	access, err := fixture.service.AddGroupAccess(ctx, fixture.adminID, groupID, groupETag, channel.AccessPrincipalInput{
		Type:   "user",
		UserID: &fixture.memberID,
	})
	if err != nil || !access.Created || access.Entry.UserID == nil || *access.Entry.UserID != fixture.memberID {
		t.Fatalf("group access add = %+v, err = %v", access, err)
	}
	if access.ETag == groupETag || access.State.CommandID <= 0 || fixture.state.Current().Checkpoint().GEID <= beforeGEID {
		t.Fatalf("group access mutation did not advance entity/geid: %+v", access)
	}
	assertACLEventTypes(t, fixture.publication, []string{"group.updated", "access.updated"})
	assertLastAccessUpdatedEvent(t, fixture.publication, realtime.Scope{Type: "group", ID: groupID}, 2)
	if _, _, err := fixture.service.GetGroup(fixture.memberID, groupID); err != nil {
		t.Fatalf("member group read after access grant = %v", err)
	}

	geidBeforeDup := fixture.state.Current().Checkpoint().GEID
	duplicate, err := fixture.service.AddGroupAccess(ctx, fixture.adminID, groupID, access.ETag, channel.AccessPrincipalInput{
		Type:   "user",
		UserID: &fixture.memberID,
	})
	if err != nil || duplicate.Created || duplicate.ETag != access.ETag || fixture.state.Current().Checkpoint().GEID != geidBeforeDup {
		t.Fatalf("duplicate group access = %+v, err = %v", duplicate, err)
	}
	deleted, err := fixture.service.DeleteGroupAccess(ctx, fixture.adminID, groupID, access.Entry.ID, duplicate.ETag)
	if err != nil || deleted.ETag == duplicate.ETag || deleted.State.CommandID <= 0 || fixture.state.Current().Checkpoint().GEID <= geidBeforeDup {
		t.Fatalf("group access delete = %+v, err = %v", deleted, err)
	}
	assertACLEventTypes(t, fixture.publication, []string{"group.updated", "access.updated"})
	assertLastAccessUpdatedEvent(t, fixture.publication, realtime.Scope{Type: "group", ID: groupID}, 3)
	if _, _, err := fixture.service.GetGroup(fixture.memberID, groupID); !errors.Is(err, channel.ErrTargetNotFound) {
		t.Fatalf("member group read after access delete = %v, want target not found", err)
	}

	parent, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name:       "Private Parent",
		Position:   2,
		Visibility: "private",
	})
	if err != nil {
		t.Fatal(err)
	}
	parentID := mustID(t, parent.ID)
	createdChannel, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID:    &parentID,
		Name:       "Private Child",
		Mode:       "voice",
		Visibility: "private",
		Capacity:   8,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, createdChannel.ID)
	_, channelETag, err := fixture.service.GetChannel(fixture.adminID, channelID)
	if err != nil {
		t.Fatal(err)
	}
	principal := channel.AccessPrincipalInput{Type: "user", UserID: &fixture.memberID}
	if _, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, channelID, channelETag, channel.ChannelAccessInput{Principal: principal}); !errors.Is(err, channel.ErrParentAccessRequired) {
		t.Fatalf("private parent channel access without parent grant = %v, want parent access required", err)
	}
	if _, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, channelID, `"channel:1:999"`, channel.ChannelAccessInput{Principal: principal, GrantParent: true}); !errors.Is(err, channel.ErrPreconditionFailed) {
		t.Fatalf("grant_parent with stale channel ETag = %v, want precondition failure", err)
	}

	// Protocol v2: grant_parent runs atomically under the single channel If-Match header.
	geidBeforeGrant := fixture.state.Current().Checkpoint().GEID
	channelAccess, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, channelID, channelETag, channel.ChannelAccessInput{Principal: principal, GrantParent: true})
	if err != nil || !channelAccess.Created || channelAccess.ETag == channelETag || channelAccess.State.CommandID <= 0 || fixture.state.Current().Checkpoint().GEID <= geidBeforeGrant {
		t.Fatalf("grant_parent channel access = %+v, err = %v", channelAccess, err)
	}
	assertACLEventTypes(t, fixture.publication, []string{"group.updated", "access.updated", "channel.updated", "access.updated"})
	assertLastAccessUpdatedEvent(t, fixture.publication, realtime.Scope{Type: "channel", ID: channelID}, 2)
	updatedParent, _, err := fixture.service.GetGroup(fixture.adminID, parentID)
	if err != nil || updatedParent.Version != 2 {
		t.Fatalf("parent group after grant_parent = %+v, err = %v", updatedParent, err)
	}
	if _, _, err := fixture.service.GetChannel(fixture.memberID, channelID); err != nil {
		t.Fatalf("member child read after atomic parent/channel grant = %v", err)
	}

	geidBeforeDup = fixture.state.Current().Checkpoint().GEID
	duplicate, err = fixture.service.AddChannelAccess(ctx, fixture.adminID, channelID, channelAccess.ETag, channel.ChannelAccessInput{Principal: principal, GrantParent: true})
	if err != nil || duplicate.Created || duplicate.ETag != channelAccess.ETag || fixture.state.Current().Checkpoint().GEID != geidBeforeDup {
		t.Fatalf("duplicate channel access = %+v, err = %v", duplicate, err)
	}
	deleted, err = fixture.service.DeleteChannelAccess(ctx, fixture.adminID, channelID, channelAccess.Entry.ID, duplicate.ETag)
	if err != nil || deleted.ETag == duplicate.ETag || deleted.State.CommandID <= 0 || fixture.state.Current().Checkpoint().GEID <= geidBeforeDup {
		t.Fatalf("channel access delete = %+v, err = %v", deleted, err)
	}
	if _, _, err := fixture.service.GetChannel(fixture.memberID, channelID); !errors.Is(err, channel.ErrTargetNotFound) {
		t.Fatalf("member child read after channel access delete = %v, want target not found", err)
	}

	// grant_parent on a root channel (without parent group) must fail with ErrParentAccessRequired.
	rootCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name: "Root Private", Mode: "voice", Visibility: "private", Capacity: 4, Position: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	rootID := mustID(t, rootCh.ID)
	if _, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, rootID, rootCh.ETag, channel.ChannelAccessInput{Principal: principal, GrantParent: true}); !errors.Is(err, channel.ErrParentAccessRequired) {
		t.Fatalf("grant_parent on root channel = %v, want ErrParentAccessRequired", err)
	}
}

// TestChannelMoveFreezesInheritedConfigAndDeleteChannelVoiceHandling verifies
// that moving an inheriting channel creates a same-transaction local config,
// unsafe capacity reductions are rejected, DeleteChannel returns ErrChannelActive
// (409 channel.in_use) when active voice members exist without a wired voice
// runtime, and revokes active voice occupants with "channel_deleted" when the
// voice runtime is wired.
func TestChannelMoveFreezesInheritedConfigAndDeleteChannelVoiceHandling(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	source, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{Name: "Source", Position: 1, Visibility: "public"})
	if err != nil {
		t.Fatal(err)
	}
	destination, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{Name: "Destination", Position: 2, Visibility: "public"})
	if err != nil {
		t.Fatal(err)
	}
	sourceID := mustID(t, source.ID)
	destinationID := mustID(t, destination.ID)
	created, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID:    &sourceID,
		Name:       "Move me",
		Mode:       "voice",
		Visibility: "public",
		Capacity:   2,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, created.ID)
	_, channelETag, err := fixture.service.GetChannel(fixture.adminID, channelID)
	if err != nil {
		t.Fatal(err)
	}
	moved, _, err := fixture.service.UpdateChannel(ctx, fixture.adminID, channelID, channelETag, channel.UpdateChannelInput{
		GroupIDSet: true,
		GroupID:    &destinationID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if moved.GroupID == nil || *moved.GroupID != strconv.FormatInt(destinationID, 10) {
		t.Fatalf("moved channel = %+v", moved)
	}
	local, exists := fixture.state.Current().Config(realtime.Scope{Type: "channel", ID: channelID})
	if !exists {
		t.Fatal("inherited channel did not freeze a local config during move")
	}
	var frozen map[string][]string
	if err := json.Unmarshal([]byte(local.Config), &frozen); err != nil {
		t.Fatal(err)
	}
	if !contains(frozen["admin"], "channel.manage") || contains(frozen["admin"], "server.manage") {
		t.Fatalf("frozen channel config = %s", local.Config)
	}
	assertLastCanonicalEvent(t, fixture.publication, "channel.updated", realtime.Scope{Type: "channel", ID: channelID}, moved)

	// Unwired voice runtime: capacity reduction below occupancy and DeleteChannel are rejected.
	publishVoiceAuthorities(t, fixture, channelID)
	_, channelETag, err = fixture.service.GetChannel(fixture.adminID, channelID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := fixture.service.UpdateChannel(ctx, fixture.adminID, channelID, channelETag, channel.UpdateChannelInput{Capacity: int64Ptr(1)}); !errors.Is(err, channel.ErrInvalidChannelState) {
		t.Fatalf("capacity below active membership = %v, want invalid channel state", err)
	}
	if _, err := fixture.service.DeleteChannel(ctx, fixture.adminID, channelID, channelETag); !errors.Is(err, channel.ErrChannelActive) {
		t.Fatalf("active channel delete without voice runtime = %v, want ErrChannelActive", err)
	}

	// Verify HTTP handler maps ErrChannelActive -> 409 channel.in_use.
	app := newChannelEcho(fixture.service, fixture.adminID)
	delReq := httptest.NewRequest(http.MethodDelete, serverBasePath+"/channels/"+strconv.FormatInt(channelID, 10), nil)
	delReq.Header.Set("If-Match", channelETag)
	delReq.Header.Set("Idempotency-Key", "delete-active-channel-01")
	delRec := httptest.NewRecorder()
	app.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusConflict {
		t.Fatalf("HTTP delete active channel without runtime = %d, body = %s", delRec.Code, delRec.Body.String())
	}
	assertErrorEnvelope(t, delRec, api.CodeChannelInUse, false)
	assertNoLegacyHeaders(t, delRec)

	// Partially wired runtime (manager without coordinator) must also return ErrChannelActive.
	fixture.service.SetVoiceRuntime(protocol.NewManager(func() time.Time { return time.UnixMilli(1_000) }), nil, testVoiceEndpoint, false)
	if _, err := fixture.service.DeleteChannel(ctx, fixture.adminID, channelID, channelETag); !errors.Is(err, channel.ErrChannelActive) {
		t.Fatalf("partially wired active channel delete = %v, want ErrChannelActive", err)
	}

	// Wired voice runtime: DeleteChannel tears down active (attached & detached)
	// voice occupants at 0ms with unified reason "channel_deleted".
	wiredFixture := newFixture(t)
	wiredCh, _, err := wiredFixture.service.CreateChannel(ctx, wiredFixture.adminID, channel.CreateChannelInput{
		Name: "Wired Voice", Mode: "voice", Visibility: "public", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	wiredChID := mustID(t, wiredCh.ID)
	manager := protocol.NewManager(time.Now)
	coordinator := realtime.NewConnectionCoordinator()
	coordinator.SetVoiceDetachGrace(5 * time.Second)
	wiredFixture.service.SetVoiceRuntime(manager, coordinator, testVoiceEndpoint, true)

	adminWS := activateTestWS(t, coordinator, wiredFixture.adminID, 100, "admin-desktop")
	memberWS := activateTestWS(t, coordinator, wiredFixture.memberID, 200, "member-phone")
	adminJoined, err := wiredFixture.service.JoinVoiceWS(ctx, adminWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: wiredChID})
	if err != nil {
		t.Fatal(err)
	}
	memberJoined, err := wiredFixture.service.JoinVoiceWS(ctx, memberWS, "127.0.0.1", realtime.VoiceJoinRequest{ChannelID: wiredChID})
	if err != nil {
		t.Fatal(err)
	}
	// Detach member so DeleteChannel covers both attached and detached occupants.
	coordinator.BeginDisconnect(memberWS, 4004, "eof")
	if auth, ok := coordinator.VoiceAuthority(wiredFixture.memberID); !ok || auth.State != realtime.VoiceAuthorityDetached {
		t.Fatalf("member should be detached before channel delete: auth=%+v ok=%t", auth, ok)
	}

	beforeEvents := len(wiredFixture.publication.Capture().Events)
	wiredApp := newChannelEcho(wiredFixture.service, wiredFixture.adminID)
	wiredDel := httptest.NewRequest(http.MethodDelete, serverBasePath+"/channels/"+wiredCh.ID, nil)
	wiredDel.Header.Set("If-Match", wiredCh.ETag)
	wiredDel.Header.Set("Idempotency-Key", "delete-wired-channel-001")
	wiredRec := httptest.NewRecorder()
	wiredApp.ServeHTTP(wiredRec, wiredDel)
	if wiredRec.Code != http.StatusNoContent {
		t.Fatalf("wired HTTP delete status = %d, body = %s", wiredRec.Code, wiredRec.Body.String())
	}
	if wiredRec.Body.Len() != 0 {
		t.Fatalf("204 delete response must have empty body, got %q", wiredRec.Body.String())
	}
	assertNoLegacyHeaders(t, wiredRec)

	if _, ok := coordinator.VoiceAuthority(wiredFixture.adminID); ok {
		t.Fatal("admin attached voice authority survived channel deletion")
	}
	if _, ok := coordinator.VoiceAuthority(wiredFixture.memberID); ok {
		t.Fatal("member detached voice authority survived channel deletion")
	}
	if _, exists := wiredFixture.state.Current().Channel(wiredChID); exists {
		t.Fatal("deleted channel remains in StateStore")
	}
	for _, rawSID := range []string{adminJoined.VoiceSessionID, memberJoined.VoiceSessionID} {
		var sid [16]byte
		_, _ = hex.Decode(sid[:], []byte(rawSID))
		if _, ok := manager.Get(sid); ok {
			t.Fatalf("UDP session %s survived channel deletion", rawSID)
		}
	}

	// Verify voice.authority.updated ("channel_deleted") precedes channel.deleted.
	afterEvents := wiredFixture.publication.Capture().Events[beforeEvents:]
	revokedByUser := make(map[int64]voiceAuthorityEventPayload)
	deletedIdx := -1
	for idx, ev := range afterEvents {
		switch ev.EventType {
		case "voice.authority.updated":
			if deletedIdx != -1 {
				t.Fatalf("voice.authority.updated appeared after channel.deleted: %v", eventTypes(afterEvents))
			}
			revokedByUser[ev.RecipientUserID] = decodeVoiceAuthorityEvent(t, ev)
		case "channel.deleted":
			deletedIdx = idx
		}
	}
	if deletedIdx < 2 {
		t.Fatalf("events after wired DeleteChannel = %v, want 2 voice.authority.updated before channel.deleted", eventTypes(afterEvents))
	}
	for userID, wantSID := range map[int64]string{
		wiredFixture.adminID:  adminJoined.VoiceSessionID,
		wiredFixture.memberID: memberJoined.VoiceSessionID,
	} {
		payload, ok := revokedByUser[userID]
		if !ok {
			t.Fatalf("missing voice.authority.updated for user %d", userID)
		}
		if payload.Reason != "channel_deleted" || payload.Authority != nil || payload.PreviousVoiceSessionID == nil || *payload.PreviousVoiceSessionID != wantSID {
			t.Fatalf("user %d revoke payload = %+v, want reason=channel_deleted prev=%s", userID, payload, wantSID)
		}
	}

	// Reattaching revoked detached session must fail with voice.session_revoked.
	memberWS2 := activateTestWS(t, coordinator, wiredFixture.memberID, 200, "member-phone")
	_, err = wiredFixture.service.AttachVoiceWS(ctx, memberWS2, realtime.VoiceAttachRequest{VoiceSessionID: memberJoined.VoiceSessionID})
	assertWSCode(t, err, api.CodeVoiceSessionRevoked)
}

// TestKeysetPaginationGroupsChannelsAndACLs verifies cursor-based keyset
// pagination (limit, cursor, next_cursor, total) across groups, channels,
// group ACLs, and channel ACLs via both service and Protocol v2 HTTP handlers.
func TestKeysetPaginationGroupsChannelsAndACLs(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	// Seed 5 groups with repeated positions to verify (position ASC, id ASC) tie-breaking.
	positions := []int64{2, 1, 2, 0, 3}
	createdGroupIDs := make([]string, 0, len(positions))
	for i, pos := range positions {
		g, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
			Name:       "Group " + strconv.Itoa(i),
			Position:   pos,
			Visibility: "public",
		})
		if err != nil {
			t.Fatal(err)
		}
		createdGroupIDs = append(createdGroupIDs, g.ID)
	}
	firstGroupID := mustID(t, createdGroupIDs[0])

	// Seed 3 channels in firstGroup and 1 root channel.
	for i, pos := range []int64{3, 1, 1} {
		if _, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
			GroupID:    &firstGroupID,
			Name:       "Grouped " + strconv.Itoa(i),
			Mode:       "voice",
			Visibility: "public",
			Capacity:   4,
			Position:   pos,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		Name:       "Root Channel",
		Mode:       "text",
		Visibility: "public",
		Capacity:   4,
		Position:   0,
	}); err != nil {
		t.Fatal(err)
	}

	app := newChannelEcho(fixture.service, fixture.adminID)

	// Paginate groups with limit=2 over HTTP.
	var collectedGroups []realtime.SnapshotGroup
	var cursor string
	for pageNum := 0; ; pageNum++ {
		path := serverBasePath + "/groups?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, app, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("groups page %d status = %d, body = %s", pageNum, rec.Code, rec.Body.String())
		}
		assertNoLegacyHeaders(t, rec)
		var page api.Page[realtime.SnapshotGroup]
		decodeSuccessData(t, rec, &page)
		if page.Total != 5 {
			t.Fatalf("groups page %d total = %d, want 5", pageNum, page.Total)
		}
		collectedGroups = append(collectedGroups, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
		if pageNum > 5 {
			t.Fatal("groups pagination did not terminate")
		}
	}
	if len(collectedGroups) != 5 {
		t.Fatalf("collected %d groups, want 5", len(collectedGroups))
	}
	for i := 1; i < len(collectedGroups); i++ {
		prev, cur := collectedGroups[i-1], collectedGroups[i]
		prevID, curID := mustID(t, prev.ID), mustID(t, cur.ID)
		if prev.Position > cur.Position || (prev.Position == cur.Position && prevID >= curID) {
			t.Fatalf("groups not in (position ASC, id ASC) order: %+v then %+v", prev, cur)
		}
	}

	// Paginate channels filtered by group_id with limit=2 over HTTP.
	var collectedChannels []realtime.SnapshotChannel
	cursor = ""
	for pageNum := 0; ; pageNum++ {
		path := serverBasePath + "/channels?group_id=" + createdGroupIDs[0] + "&limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, app, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("channels page %d status = %d, body = %s", pageNum, rec.Code, rec.Body.String())
		}
		var page api.Page[realtime.SnapshotChannel]
		decodeSuccessData(t, rec, &page)
		if page.Total != 3 {
			t.Fatalf("channels page %d total = %d, want 3", pageNum, page.Total)
		}
		collectedChannels = append(collectedChannels, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
		if pageNum > 5 {
			t.Fatal("channels pagination did not terminate")
		}
	}
	if len(collectedChannels) != 3 {
		t.Fatalf("collected %d grouped channels, want 3", len(collectedChannels))
	}
	for i := 1; i < len(collectedChannels); i++ {
		prev, cur := collectedChannels[i-1], collectedChannels[i]
		prevID, curID := mustID(t, prev.ID), mustID(t, cur.ID)
		if prev.Position > cur.Position || (prev.Position == cur.Position && prevID >= curID) {
			t.Fatalf("channels not in (position ASC, id ASC) order: %+v then %+v", prev, cur)
		}
	}

	// Verify empty list serializes items as [] (never null) and next_cursor as null.
	emptyGroup, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name: "Empty For Channels", Position: 99, Visibility: "public",
	})
	if err != nil {
		t.Fatal(err)
	}
	emptyRec := doJSON(t, app, http.MethodGet, serverBasePath+"/channels?group_id="+emptyGroup.ID, "", nil)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("empty channels status = %d, body = %s", emptyRec.Code, emptyRec.Body.String())
	}
	var rawEmpty struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &rawEmpty); err != nil {
		t.Fatal(err)
	}
	if string(rawEmpty.Data["items"]) != "[]" || string(rawEmpty.Data["next_cursor"]) != "null" {
		t.Fatalf("empty page encoding = %s", emptyRec.Body.String())
	}

	// Paginate group ACLs and channel ACLs with tagged AccessPrincipal (user + role).
	privGroup, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{
		Name: "ACL Paginated Group", Position: 10, Visibility: "private",
	})
	if err != nil {
		t.Fatal(err)
	}
	privGroupID := mustID(t, privGroup.ID)
	privGroupETag := privGroup.ETag
	// Note: admin already has creator ACL entry #1 on privGroup; add member user (#2) and role "member" (#3).
	memberRole := "member"
	m1, err := fixture.service.AddGroupAccess(ctx, fixture.adminID, privGroupID, privGroupETag, channel.AccessPrincipalInput{Type: "user", UserID: &fixture.memberID})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := fixture.service.AddGroupAccess(ctx, fixture.adminID, privGroupID, m1.ETag, channel.AccessPrincipalInput{Type: "role", RoleKey: &memberRole})
	if err != nil {
		t.Fatal(err)
	}

	var collectedGroupACLs []channel.AccessResponse
	cursor = ""
	for pageNum := 0; ; pageNum++ {
		path := serverBasePath + "/groups/" + privGroup.ID + "/access?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, app, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("group access page %d status = %d, body = %s", pageNum, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("ETag") != m2.ETag {
			t.Fatalf("group access ETag = %q, want %q", rec.Header().Get("ETag"), m2.ETag)
		}
		var page api.Page[channel.AccessResponse]
		decodeSuccessData(t, rec, &page)
		if page.Total != 3 {
			t.Fatalf("group access total = %d, want 3", page.Total)
		}
		collectedGroupACLs = append(collectedGroupACLs, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if len(collectedGroupACLs) != 3 {
		t.Fatalf("collected %d group ACLs, want 3", len(collectedGroupACLs))
	}
	sawUser, sawRole := false, false
	for _, entry := range collectedGroupACLs {
		switch entry.Principal.Kind {
		case "user":
			if entry.Principal.ID == nil || entry.Principal.RoleKey != nil {
				t.Fatalf("malformed user principal DTO: %+v", entry.Principal)
			}
			if *entry.Principal.ID == strconv.FormatInt(fixture.memberID, 10) {
				sawUser = true
			}
		case "role":
			if entry.Principal.RoleKey == nil || *entry.Principal.RoleKey != "member" || entry.Principal.ID != nil {
				t.Fatalf("malformed role principal DTO: %+v", entry.Principal)
			}
			sawRole = true
		default:
			t.Fatalf("unexpected principal kind: %+v", entry.Principal)
		}
	}
	if !sawUser || !sawRole {
		t.Fatalf("expected both user and role principals in group ACLs: %+v", collectedGroupACLs)
	}

	// Channel ACL pagination with limit=1 across 3 entries (admin creator + member user + member role).
	privCh, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID: &privGroupID, Name: "ACL Paginated Channel", Mode: "voice", Visibility: "private", Capacity: 4, Position: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	privChID := mustID(t, privCh.ID)
	c1, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, privChID, privCh.ETag, channel.ChannelAccessInput{
		Principal: channel.AccessPrincipalInput{Type: "user", UserID: &fixture.memberID},
	})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := fixture.service.AddChannelAccess(ctx, fixture.adminID, privChID, c1.ETag, channel.ChannelAccessInput{
		Principal: channel.AccessPrincipalInput{Type: "role", RoleKey: &memberRole},
	})
	if err != nil {
		t.Fatal(err)
	}

	var collectedChanACLs []channel.AccessResponse
	cursor = ""
	for pageNum := 0; ; pageNum++ {
		path := serverBasePath + "/channels/" + privCh.ID + "/access?limit=1"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		rec := doJSON(t, app, http.MethodGet, path, "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("channel access page %d status = %d, body = %s", pageNum, rec.Code, rec.Body.String())
		}
		if rec.Header().Get("ETag") != c2.ETag {
			t.Fatalf("channel access ETag = %q, want %q", rec.Header().Get("ETag"), c2.ETag)
		}
		var page api.Page[channel.AccessResponse]
		decodeSuccessData(t, rec, &page)
		if page.Total != 3 {
			t.Fatalf("channel access total = %d, want 3", page.Total)
		}
		collectedChanACLs = append(collectedChanACLs, page.Items...)
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	if len(collectedChanACLs) != 3 {
		t.Fatalf("collected %d channel ACLs, want 3", len(collectedChanACLs))
	}
	for i := 1; i < len(collectedChanACLs); i++ {
		if mustID(t, collectedChanACLs[i-1].ID) >= mustID(t, collectedChanACLs[i].ID) {
			t.Fatalf("channel ACLs not strictly ascending by ID: %+v", collectedChanACLs)
		}
	}
}

// TestHTTPHandlersProtocolV2EnvelopesAccessAndValidation verifies the mounted
// /api/v2/servers/:server_id/* channel handlers: disjoint envelopes, strong
// ETags, absence of legacy custom state headers, tagged AccessPrincipal
// requests/responses, atomic grant_parent under a single If-Match, durable
// idempotency replay and mismatch, and exact validation field attribution in
// details.fields.
func TestHTTPHandlersProtocolV2EnvelopesAccessAndValidation(t *testing.T) {
	fixture := newFixture(t)
	app := newChannelEcho(fixture.service, fixture.adminID)

	// Create private group via HTTP v2.
	createGroupRec := doJSON(t, app, http.MethodPost, serverBasePath+"/groups", `{"name":"HTTP Group","position":1,"visibility":"private"}`, map[string]string{
		"Idempotency-Key": "create-group-http-0001",
	})
	if createGroupRec.Code != http.StatusCreated {
		t.Fatalf("POST group status = %d, body = %s", createGroupRec.Code, createGroupRec.Body.String())
	}
	assertNoLegacyHeaders(t, createGroupRec)
	var group realtime.SnapshotGroup
	decodeSuccessData(t, createGroupRec, &group)
	groupID := mustID(t, group.ID)
	if group.Version != 1 || createGroupRec.Header().Get("ETag") != group.ETag {
		t.Fatalf("created group = %+v, ETag header = %q", group, createGroupRec.Header().Get("ETag"))
	}

	// Durable idempotency replay with same key & payload reproduces exact 201 + ETag.
	replayRec := doJSON(t, app, http.MethodPost, serverBasePath+"/groups", `{"name":"HTTP Group","position":1,"visibility":"private"}`, map[string]string{
		"Idempotency-Key": "create-group-http-0001",
	})
	if replayRec.Code != http.StatusCreated || replayRec.Header().Get("ETag") != group.ETag || replayRec.Body.String() != createGroupRec.Body.String() {
		t.Fatalf("durable replay mismatch: status=%d etag=%q body=%s", replayRec.Code, replayRec.Header().Get("ETag"), replayRec.Body.String())
	}
	// Reusing Idempotency-Key with different payload -> 409 request.idempotency_mismatch.
	mismatchRec := doJSON(t, app, http.MethodPost, serverBasePath+"/groups", `{"name":"Different","position":1,"visibility":"private"}`, map[string]string{
		"Idempotency-Key": "create-group-http-0001",
	})
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("idempotency mismatch status = %d, body = %s", mismatchRec.Code, mismatchRec.Body.String())
	}
	assertErrorEnvelope(t, mismatchRec, api.CodeIdempotencyMismatch, false)

	// GET group returns strong ETag and disjoint success envelope.
	getRec := doJSON(t, app, http.MethodGet, serverBasePath+"/groups/"+group.ID, "", nil)
	if getRec.Code != http.StatusOK || getRec.Header().Get("ETag") != group.ETag {
		t.Fatalf("GET group status=%d etag=%q body=%s", getRec.Code, getRec.Header().Get("ETag"), getRec.Body.String())
	}
	assertNoLegacyHeaders(t, getRec)

	// PATCH group: missing If-Match -> 428, combined If-Match -> 400 details.fields["If-Match"], valid -> 200.
	missingRec := doJSON(t, app, http.MethodPatch, serverBasePath+"/groups/"+group.ID, `{"name":"Renamed"}`, map[string]string{
		"Idempotency-Key": "patch-group-missing-01",
	})
	if missingRec.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing If-Match status = %d, body = %s", missingRec.Code, missingRec.Body.String())
	}
	assertErrorEnvelope(t, missingRec, api.CodePreconditionRequired, false)

	combinedRec := doJSON(t, app, http.MethodPatch, serverBasePath+"/groups/"+group.ID, `{"name":"Combined"}`, map[string]string{
		"If-Match":        group.ETag + `, "group:other:1"`,
		"Idempotency-Key": "patch-group-combined-1",
	})
	assertValidationField(t, combinedRec, "If-Match")

	patchRec := doJSON(t, app, http.MethodPatch, serverBasePath+"/groups/"+group.ID, `{"name":"Renamed"}`, map[string]string{
		"If-Match":        group.ETag,
		"Idempotency-Key": "patch-group-valid-0001",
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH group status = %d, body = %s", patchRec.Code, patchRec.Body.String())
	}
	assertNoLegacyHeaders(t, patchRec)
	var patchedGroup realtime.SnapshotGroup
	decodeSuccessData(t, patchRec, &patchedGroup)
	if patchedGroup.Version != 2 || patchRec.Header().Get("ETag") != patchedGroup.ETag {
		t.Fatalf("patched group = %+v, ETag = %q", patchedGroup, patchRec.Header().Get("ETag"))
	}

	// Create private channel inside private group via HTTP v2.
	createChBody := `{"group_id":"` + group.ID + `","name":"Private Room","mode":"voice","temporary":false,"visibility":"private","capacity":4,"position":1,"pinned":false}`
	createChRec := doJSON(t, app, http.MethodPost, serverBasePath+"/channels", createChBody, map[string]string{
		"Idempotency-Key": "create-chan-http-00001",
	})
	if createChRec.Code != http.StatusCreated {
		t.Fatalf("POST channel status = %d, body = %s", createChRec.Code, createChRec.Body.String())
	}
	assertNoLegacyHeaders(t, createChRec)
	var ch realtime.SnapshotChannel
	decodeSuccessData(t, createChRec, &ch)

	// POST channel access without grant_parent -> 409 channel.private_parent_required.
	memberIDStr := strconv.FormatInt(fixture.memberID, 10)
	noParentRec := doJSON(t, app, http.MethodPost, serverBasePath+"/channels/"+ch.ID+"/access",
		`{"principal":{"kind":"user","id":"`+memberIDStr+`"}}`,
		map[string]string{"If-Match": ch.ETag, "Idempotency-Key": "chan-acl-no-parent-001"},
	)
	if noParentRec.Code != http.StatusConflict {
		t.Fatalf("channel access without grant_parent = %d, body = %s", noParentRec.Code, noParentRec.Body.String())
	}
	assertErrorEnvelope(t, noParentRec, api.CodeChannelPrivateParentRequired, false)

	// POST channel access WITH grant_parent: true under single channel If-Match.
	grantParentRec := doJSON(t, app, http.MethodPost, serverBasePath+"/channels/"+ch.ID+"/access",
		`{"principal":{"kind":"user","id":"`+memberIDStr+`"},"grant_parent":true}`,
		map[string]string{"If-Match": ch.ETag, "Idempotency-Key": "chan-acl-grant-par-001"},
	)
	if grantParentRec.Code != http.StatusCreated {
		t.Fatalf("channel access grant_parent = %d, body = %s", grantParentRec.Code, grantParentRec.Body.String())
	}
	assertNoLegacyHeaders(t, grantParentRec)
	var accessResp channel.AccessResponse
	decodeSuccessData(t, grantParentRec, &accessResp)
	if accessResp.Principal.Kind != "user" || accessResp.Principal.ID == nil || *accessResp.Principal.ID != memberIDStr || accessResp.Principal.RoleKey != nil {
		t.Fatalf("channel access response = %+v", accessResp)
	}
	newChanETag := grantParentRec.Header().Get("ETag")
	if newChanETag == "" || newChanETag == ch.ETag {
		t.Fatalf("channel access updated ETag = %q, old = %q", newChanETag, ch.ETag)
	}

	// Duplicate channel access returns 200 OK with unchanged ETag.
	dupRec := doJSON(t, app, http.MethodPost, serverBasePath+"/channels/"+ch.ID+"/access",
		`{"principal":{"kind":"user","id":"`+memberIDStr+`"},"grant_parent":true}`,
		map[string]string{"If-Match": newChanETag, "Idempotency-Key": "chan-acl-dup-00000001"},
	)
	if dupRec.Code != http.StatusOK || dupRec.Header().Get("ETag") != newChanETag {
		t.Fatalf("duplicate channel access status=%d etag=%q body=%s", dupRec.Code, dupRec.Header().Get("ETag"), dupRec.Body.String())
	}

	// Role principal on group access + DELETE returns 204 with updated ETag.
	_, refreshedGroupETag, err := fixture.service.GetGroup(fixture.adminID, groupID)
	if err != nil {
		t.Fatal(err)
	}
	roleRec := doJSON(t, app, http.MethodPost, serverBasePath+"/groups/"+group.ID+"/access",
		`{"principal":{"kind":"role","role_key":"member"}}`,
		map[string]string{"If-Match": refreshedGroupETag, "Idempotency-Key": "group-acl-role-000001"},
	)
	if roleRec.Code != http.StatusCreated {
		t.Fatalf("group role ACL status = %d, body = %s", roleRec.Code, roleRec.Body.String())
	}
	var roleAccess channel.AccessResponse
	decodeSuccessData(t, roleRec, &roleAccess)
	if roleAccess.Principal.Kind != "role" || roleAccess.Principal.RoleKey == nil || *roleAccess.Principal.RoleKey != "member" || roleAccess.Principal.ID != nil {
		t.Fatalf("role access response = %+v", roleAccess)
	}
	roleETag := roleRec.Header().Get("ETag")
	delRoleRec := doJSON(t, app, http.MethodDelete, serverBasePath+"/groups/"+group.ID+"/access/"+roleAccess.ID, "", map[string]string{
		"If-Match":        roleETag,
		"Idempotency-Key": "group-acl-role-del-001",
	})
	if delRoleRec.Code != http.StatusNoContent || delRoleRec.Body.Len() != 0 || delRoleRec.Header().Get("ETag") == "" || delRoleRec.Header().Get("ETag") == roleETag {
		t.Fatalf("DELETE group access status=%d etag=%q body=%q", delRoleRec.Code, delRoleRec.Header().Get("ETag"), delRoleRec.Body.String())
	}
	assertNoLegacyHeaders(t, delRoleRec)

	// Exact validation field attribution table (Protocol v2 §2.1).
	validationCases := []struct {
		name      string
		method    string
		path      string
		body      string
		headers   map[string]string
		wantField string
	}{
		{
			name:      "groups invalid limit",
			method:    http.MethodGet,
			path:      serverBasePath + "/groups?limit=0",
			wantField: "limit",
		},
		{
			name:      "groups invalid cursor not attributed to limit",
			method:    http.MethodGet,
			path:      serverBasePath + "/groups?cursor=not-a-valid-cursor",
			wantField: "cursor",
		},
		{
			name:      "channels invalid cursor",
			method:    http.MethodGet,
			path:      serverBasePath + "/channels?cursor=not-a-valid-cursor",
			wantField: "cursor",
		},
		{
			name:      "channels invalid group_id query",
			method:    http.MethodGet,
			path:      serverBasePath + "/channels?group_id=abc",
			wantField: "group_id",
		},
		{
			name:      "get group invalid path id",
			method:    http.MethodGet,
			path:      serverBasePath + "/groups/not-a-snowflake",
			wantField: "id",
		},
		{
			name:   "patch group empty body attributed to body not name",
			method: http.MethodPatch,
			path:   serverBasePath + "/groups/" + group.ID,
			body:   `{}`,
			headers: map[string]string{
				"If-Match":        patchedGroup.ETag,
				"Idempotency-Key": "val-empty-group-body-1",
			},
			wantField: "body",
		},
		{
			name:   "patch group bad idempotency key",
			method: http.MethodPatch,
			path:   serverBasePath + "/groups/" + group.ID,
			body:   `{"name":"X"}`,
			headers: map[string]string{
				"If-Match":        patchedGroup.ETag,
				"Idempotency-Key": "short",
			},
			wantField: "Idempotency-Key",
		},
		{
			name:   "create temporary non-voice channel attributed to mode",
			method: http.MethodPost,
			path:   serverBasePath + "/channels",
			body:   `{"name":"Bad Temp","mode":"text","temporary":true,"visibility":"public","position":1,"pinned":false}`,
			headers: map[string]string{
				"Idempotency-Key": "val-temp-text-mode-001",
			},
			wantField: "mode",
		},
		{
			name:   "patch channel empty body attributed to body",
			method: http.MethodPatch,
			path:   serverBasePath + "/channels/" + ch.ID,
			body:   `{}`,
			headers: map[string]string{
				"If-Match":        newChanETag,
				"Idempotency-Key": "val-empty-chan-body-01",
			},
			wantField: "body",
		},
		{
			name:   "patch channel immutable mode",
			method: http.MethodPatch,
			path:   serverBasePath + "/channels/" + ch.ID,
			body:   `{"mode":"text"}`,
			headers: map[string]string{
				"If-Match":        newChanETag,
				"Idempotency-Key": "val-immut-mode-000001",
			},
			wantField: "mode",
		},
		{
			name:   "patch channel immutable temporary",
			method: http.MethodPatch,
			path:   serverBasePath + "/channels/" + ch.ID,
			body:   `{"temporary":true}`,
			headers: map[string]string{
				"If-Match":        newChanETag,
				"Idempotency-Key": "val-immut-temp-000001",
			},
			wantField: "temporary",
		},
		{
			name:   "patch channel immutable created_by",
			method: http.MethodPatch,
			path:   serverBasePath + "/channels/" + ch.ID,
			body:   `{"created_by":"123"}`,
			headers: map[string]string{
				"If-Match":        newChanETag,
				"Idempotency-Key": "val-immut-creator-001",
			},
			wantField: "created_by",
		},
		{
			name:   "patch channel invalid group_id",
			method: http.MethodPatch,
			path:   serverBasePath + "/channels/" + ch.ID,
			body:   `{"group_id":"bad"}`,
			headers: map[string]string{
				"If-Match":        newChanETag,
				"Idempotency-Key": "val-bad-group-id-0001",
			},
			wantField: "group_id",
		},
		{
			name:   "group access rejects grant_parent",
			method: http.MethodPost,
			path:   serverBasePath + "/groups/" + group.ID + "/access",
			body:   `{"principal":{"kind":"user","id":"` + memberIDStr + `"},"grant_parent":true}`,
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-group-grant-par-01",
			},
			wantField: "grant_parent",
		},
		{
			name:   "access user principal rejects role_key",
			method: http.MethodPost,
			path:   serverBasePath + "/groups/" + group.ID + "/access",
			body:   `{"principal":{"kind":"user","id":"` + memberIDStr + `","role_key":"member"}}`,
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-user-with-role-01",
			},
			wantField: "principal.role_key",
		},
		{
			name:   "access user principal invalid id",
			method: http.MethodPost,
			path:   serverBasePath + "/groups/" + group.ID + "/access",
			body:   `{"principal":{"kind":"user","id":"not-a-number"}}`,
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-user-bad-id-00001",
			},
			wantField: "principal.id",
		},
		{
			name:   "access role principal rejects id",
			method: http.MethodPost,
			path:   serverBasePath + "/groups/" + group.ID + "/access",
			body:   `{"principal":{"kind":"role","id":"` + memberIDStr + `","role_key":"member"}}`,
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-role-with-id-0001",
			},
			wantField: "principal.id",
		},
		{
			name:   "access role principal missing role_key",
			method: http.MethodPost,
			path:   serverBasePath + "/groups/" + group.ID + "/access",
			body:   `{"principal":{"kind":"role"}}`,
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-role-no-key-00001",
			},
			wantField: "principal.role_key",
		},
		{
			name:      "list group access invalid cursor",
			method:    http.MethodGet,
			path:      serverBasePath + "/groups/" + group.ID + "/access?cursor=bad",
			wantField: "cursor",
		},
		{
			name:   "delete group access invalid access_id",
			method: http.MethodDelete,
			path:   serverBasePath + "/groups/" + group.ID + "/access/bad",
			headers: map[string]string{
				"If-Match":        delRoleRec.Header().Get("ETag"),
				"Idempotency-Key": "val-bad-access-id-001",
			},
			wantField: "access_id",
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSON(t, app, tc.method, tc.path, tc.body, tc.headers)
			assertValidationField(t, rec, tc.wantField)
		})
	}
}

// TestChannelDeletePublishesCascadedMuteInvalidation verifies a database
// cascade emits the consolidated Protocol v2 moderation.updated event (with
// ScopeDTO and integer moderation_epoch) plus a flat targeted self.updated
// event in the same immutable publication as the channel.deleted tombstone.
func TestChannelDeletePublishesCascadedMuteInvalidation(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()

	group, _, err := fixture.service.CreateGroup(ctx, fixture.adminID, channel.CreateGroupInput{Name: "Moderated", Position: 1, Visibility: "public"})
	if err != nil {
		t.Fatal(err)
	}
	groupID := mustID(t, group.ID)
	channelSnapshot, _, err := fixture.service.CreateChannel(ctx, fixture.adminID, channel.CreateChannelInput{
		GroupID:    &groupID,
		Name:       "Voice",
		Mode:       "voice",
		Visibility: "public",
		Capacity:   2,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	channelID := mustID(t, channelSnapshot.ID)
	if _, err := fixture.stores.Mutes.Create(ctx, store.MuteInput{
		ScopeType: "channel",
		ChannelID: &channelID,
		UserID:    fixture.memberID,
		Kind:      "voice",
		CreatedBy: &fixture.adminID,
		Reason:    "test",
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

	etag, err := realtime.NumericEntityETag("channel", channelID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.service.DeleteChannel(ctx, fixture.adminID, channelID, etag); err != nil {
		t.Fatal(err)
	}
	if fixture.state.Current().ModerationEpoch() != 1 {
		t.Fatalf("moderation epoch = %d, want 1", fixture.state.Current().ModerationEpoch())
	}

	var sawModerationUpdated, sawSelfUpdated bool
	for _, event := range fixture.publication.Capture().Events {
		switch event.EventType {
		case "moderation.updated":
			if event.Scope != (realtime.Scope{Type: "channel", ID: channelID}) {
				continue
			}
			if event.DeliveryPolicy != realtime.StateDeliveryVisibleBefore {
				t.Fatalf("moderation.updated policy = %d, want visible-before", event.DeliveryPolicy)
			}
			var data struct {
				Scope           realtime.ScopeDTO `json:"scope"`
				ModerationEpoch uint64            `json:"moderation_epoch"`
			}
			if err := json.Unmarshal(event.Data, &data); err != nil {
				t.Fatalf("unmarshal moderation.updated %s: %v", event.Data, err)
			}
			wantScope := realtime.ScopeDTO{Kind: "channel", ID: strconv.FormatInt(channelID, 10)}
			if data.Scope != wantScope || data.ModerationEpoch != 1 {
				t.Fatalf("moderation.updated data = %s", event.Data)
			}
			sawModerationUpdated = true
		case "self.updated":
			if event.DeliveryPolicy != realtime.StateDeliveryUserTargeted || event.RecipientUserID != fixture.memberID {
				t.Fatalf("self.updated metadata = %+v", event)
			}
			var self realtime.SnapshotSelf
			if err := json.Unmarshal(event.Data, &self); err != nil {
				t.Fatalf("unmarshal self.updated %s: %v", event.Data, err)
			}
			if self.UserID != strconv.FormatInt(fixture.memberID, 10) || len(self.ActiveMutes) != 0 {
				t.Fatalf("self.updated payload = %+v, want member with 0 active mutes", self)
			}
			sawSelfUpdated = true
		}
	}
	if !sawModerationUpdated {
		t.Fatal("cascaded moderation.updated event missing")
	}
	if !sawSelfUpdated {
		t.Fatal("cascaded targeted self.updated event missing")
	}
}

const serverBasePath = "/api/v2/servers/" + testServerID

// newChannelEcho mounts all Protocol v2 channel/group/ACL routes behind a
// deterministic test AuthN middleware so handler tests exercise the exact
// handler contracts without depending on JWT issuance.
func newChannelEcho(svc *channel.Service, actorID int64) *echo.Echo {
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = api.NewErrorHandler(slog.New(slog.NewTextHandler(io.Discard, nil)))
	app.Use(rbacecho.AuthN(func(*echo.Context) (*rbac.Principal, error) {
		return &rbac.Principal{UserID: actorID}, nil
	}))
	srv := app.Group("/api/v2/servers/:server_id")
	srv.GET("/groups", channel.ListGroupsHandler(svc))
	srv.POST("/groups", channel.CreateGroupHandler(svc))
	srv.GET("/groups/:id", channel.GetGroupHandler(svc))
	srv.PATCH("/groups/:id", channel.UpdateGroupHandler(svc))
	srv.DELETE("/groups/:id", channel.DeleteGroupHandler(svc))
	srv.GET("/groups/:id/access", channel.ListGroupAccessHandler(svc))
	srv.POST("/groups/:id/access", channel.AddGroupAccessHandler(svc))
	srv.DELETE("/groups/:id/access/:access_id", channel.DeleteGroupAccessHandler(svc))
	srv.GET("/channels", channel.ListChannelsHandler(svc))
	srv.POST("/channels", channel.CreateChannelHandler(svc))
	srv.GET("/channels/:id", channel.GetChannelHandler(svc))
	srv.PATCH("/channels/:id", channel.UpdateChannelHandler(svc))
	srv.DELETE("/channels/:id", channel.DeleteChannelHandler(svc))
	srv.POST("/channels/:id/members/:user_id/kick", channel.KickVoiceMemberHandler(svc))
	srv.GET("/channels/:id/access", channel.ListChannelAccessHandler(svc))
	srv.POST("/channels/:id/access", channel.AddChannelAccessHandler(svc))
	srv.DELETE("/channels/:id/access/:access_id", channel.DeleteChannelAccessHandler(svc))
	return app
}

func doJSON(t *testing.T, app *echo.Echo, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func decodeSuccessData(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal success envelope %s: %v", rec.Body.String(), err)
	}
	if string(raw["code"]) != `"`+api.CodeOK+`"` {
		t.Fatalf("success envelope code = %s, body = %s", raw["code"], rec.Body.String())
	}
	if _, hasMsg := raw["message"]; hasMsg {
		t.Fatalf("Protocol v2 success envelope must omit message: %s", rec.Body.String())
	}
	if _, hasRetry := raw["retryable"]; hasRetry {
		t.Fatalf("Protocol v2 success envelope must omit retryable: %s", rec.Body.String())
	}
	if err := json.Unmarshal(raw["data"], dst); err != nil {
		t.Fatalf("unmarshal success data %s: %v", raw["data"], err)
	}
}

func assertErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder, wantCode string, wantRetryable bool) {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal error envelope %s: %v", rec.Body.String(), err)
	}
	if raw["code"] != wantCode {
		t.Fatalf("error code = %v, want %q; body = %s", raw["code"], wantCode, rec.Body.String())
	}
	if _, hasData := raw["data"]; hasData {
		t.Fatalf("Protocol v2 error envelope must omit data: %s", rec.Body.String())
	}
	if retryable, ok := raw["retryable"].(bool); !ok || retryable != wantRetryable {
		t.Fatalf("error retryable = %v, want %t; body = %s", raw["retryable"], wantRetryable, rec.Body.String())
	}
	if msg, _ := raw["message"].(string); msg == "" {
		t.Fatalf("error message must be non-empty: %s", rec.Body.String())
	}
}

func assertValidationField(t *testing.T, rec *httptest.ResponseRecorder, wantField string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("validation status = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
	assertErrorEnvelope(t, rec, api.CodeInvalidParameters, false)
	var envelope struct {
		Details struct {
			Fields map[string]string `json:"fields"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal validation details %s: %v", rec.Body.String(), err)
	}
	if envelope.Details.Fields[wantField] == "" {
		t.Fatalf("details.fields = %+v, want non-empty message for %q; body = %s", envelope.Details.Fields, wantField, rec.Body.String())
	}
}

func assertNoLegacyHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for name := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(name), "x-zephyr-") {
			t.Fatalf("unexpected legacy v1 header %s: %v", name, rec.Header().Values(name))
		}
	}
}

// publishVoiceAuthorities installs two valid runtime authorities through the
// normal StatePublication boundary to model active channel occupancy.
func publishVoiceAuthorities(t *testing.T, fixture fixture, channelID int64) {
	t.Helper()
	candidate, err := fixture.state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	for index, userID := range []int64{fixture.adminID, fixture.memberID} {
		var connectionID [16]byte
		var sessionID [16]byte
		connectionID[0] = byte(index + 1)
		sessionID[0] = byte(index + 1)
		if err := candidate.SetVoiceAuthority(userID, &realtime.VoiceAuthority{
			UserID:                   userID,
			ChannelID:                channelID,
			ControlConnectionID:      connectionID,
			ConnectionGeneration:     1,
			VoiceSessionID:           sessionID,
			VoiceAuthorityGeneration: 1,
			JoinedAt:                 1_000,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}
}

// assertDeletedEvent verifies the sanitized Protocol v2 delete tombstone
// carrying only {"id": "<snowflake>"}.
func assertDeletedEvent(t *testing.T, publication *realtime.StatePublication, eventType string, scope realtime.Scope, id int64) {
	t.Helper()
	events := publication.Capture().Events
	for index := len(events) - 1; index >= 0; index-- {
		if events[index].EventType != eventType {
			continue
		}
		if events[index].Scope != scope || events[index].DeliveryPolicy != realtime.StateDeliveryVisibleBefore {
			t.Fatalf("%s metadata = %+v", eventType, events[index])
		}
		var data map[string]any
		if err := json.Unmarshal(events[index].Data, &data); err != nil {
			t.Fatal(err)
		}
		if len(data) != 1 || data["id"] != strconv.FormatInt(id, 10) {
			t.Fatalf("%s data = %s, want only {\"id\":%q}", eventType, events[index].Data, strconv.FormatInt(id, 10))
		}
		return
	}
	t.Fatalf("event %q missing from %+v", eventType, events)
}

func assertLastAccessUpdatedEvent(t *testing.T, publication *realtime.StatePublication, wantScope realtime.Scope, wantVersion int64) {
	t.Helper()
	events := publication.Capture().Events
	for index := len(events) - 1; index >= 0; index-- {
		if events[index].EventType != "access.updated" {
			continue
		}
		if events[index].Scope != wantScope {
			t.Fatalf("access.updated scope = %+v, want %+v", events[index].Scope, wantScope)
		}
		var payload struct {
			Scope   realtime.ScopeDTO `json:"scope"`
			Version int64             `json:"version"`
		}
		if err := json.Unmarshal(events[index].Data, &payload); err != nil {
			t.Fatalf("unmarshal access.updated %s: %v", events[index].Data, err)
		}
		if payload.Scope != realtime.ScopeToDTO(wantScope) || payload.Version != wantVersion {
			t.Fatalf("access.updated payload = %+v, want scope=%+v version=%d", payload, realtime.ScopeToDTO(wantScope), wantVersion)
		}
		return
	}
	t.Fatalf("access.updated missing from %+v", eventTypes(events))
}

// assertACLEventTypes verifies that a command emitted the ordered canonical and
// ACL invalidation event sequence.
func assertACLEventTypes(t *testing.T, publication *realtime.StatePublication, want []string) {
	t.Helper()
	events := publication.Capture().Events
	if len(events) < len(want) {
		t.Fatalf("events = %+v, want suffix %v", events, want)
	}
	for start := len(events) - len(want); start >= 0; start-- {
		matched := true
		for index, eventType := range want {
			if events[start+index].EventType != eventType {
				matched = false
				break
			}
		}
		if matched {
			return
		}
	}
	t.Fatalf("event sequence = %v, want %v", eventTypes(events), want)
}

// eventTypes converts event records to a compact sequence for failed assertions.
func eventTypes(events []realtime.StateEvent) []string {
	values := make([]string, 0, len(events))
	for _, event := range events {
		values = append(values, event.EventType)
	}
	return values
}

// stringPtr returns a stable optional string test value.
func stringPtr(value string) *string { return &value }

// int64Ptr returns a stable optional int64 test value.
func int64Ptr(value int64) *int64 { return &value }

// contains reports whether values holds want.
func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

// fixture owns an isolated sequenced channel service and its seeded users.
type fixture struct {
	service     *channel.Service
	stores      *store.Stores
	state       *realtime.StateStore
	publication *realtime.StatePublication
	visibility  *realtime.VisibilityResolver
	adminID     int64
	memberID    int64
}

// newFixture creates seeded role state before loading StateStore so scoped
// authorization observes the exact bindings used by the tests.
func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	conn, err := store.Open(filepath.Join(t.TempDir(), "channel.db"))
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
	stores := store.New(conn, idGen, func() int64 { return 1_000 })
	if err := stores.SeedAndVerify(ctx); err != nil {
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
	if _, err := stores.Roles.InsertBinding(ctx, admin.ID, "admin", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, member.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	state, err := realtime.NewStateStoreWithEpoch(ctx, stores, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, func() int64 { return 1_000 })
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, idGen, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := sequencer.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	service := channel.NewService(stores, &testPrincipalMutations{})
	service.SetStateMutationGate(realtime.NewMutationGate())
	service.SetStateCommandRuntime(state, sequencer)
	requestSigner, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(stores, requestSigner)
	if err != nil {
		t.Fatal(err)
	}
	service.SetDurableIdempotency(durable)
	return fixture{
		service:     service,
		stores:      stores,
		state:       state,
		publication: publication,
		visibility:  visibility,
		adminID:     admin.ID,
		memberID:    member.ID,
	}
}

// testPrincipalMutations serializes every fixture mutation like the production
// per-principal barrier while keeping focused tests independent of auth cache.
type testPrincipalMutations struct {
	mu sync.Mutex
}

// LockMutation satisfies channel.PrincipalMutations for the fixture.
func (m *testPrincipalMutations) LockMutation(...int64) func() {
	m.mu.Lock()
	return m.mu.Unlock
}

// assertLastCanonicalEvent checks the last ordinary event for its exact scope
// and candidate-derived JSON payload.
func assertLastCanonicalEvent[T any](t *testing.T, publication *realtime.StatePublication, eventType string, scope realtime.Scope, want T) {
	t.Helper()
	events := publication.Capture().Events
	for index := len(events) - 1; index >= 0; index-- {
		if events[index].EventType != eventType {
			continue
		}
		if events[index].Scope != scope {
			t.Fatalf("%s scope = %+v, want %+v", eventType, events[index].Scope, scope)
		}
		got, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		if string(events[index].Data) != string(got) {
			t.Fatalf("%s data = %s, want %s", eventType, events[index].Data, got)
		}
		return
	}
	t.Fatalf("event %q missing from %+v", eventType, events)
}

// mustID parses a canonical wire snowflake for test assertions.
func mustID(t *testing.T, raw string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid snowflake %q", raw)
	}
	return id
}
