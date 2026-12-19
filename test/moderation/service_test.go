package moderation_test

import (
	"context"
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
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/moderation"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/validation"
)

const (
	moderationTestEpoch    = "0123456789abcdef0123456789abcdef"
	moderationTestServerID = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	moderationServerBase   = "/api/v2/servers/" + moderationTestServerID
)

// TestMuteCommandsEnforceRankETagsRelativeDurationAndEvents verifies Protocol
// v2 relative duration_ms creation, update (duration_ms / clear_expiry / reason),
// integer Version and ModerationEpoch, consolidated moderation.updated events,
// flat targeted self.updated events, and rank/ETag protection.
func TestMuteCommandsEnforceRankETagsRelativeDurationAndEvents(t *testing.T) {
	fixture := newFixture(t)
	// Align clock to wall clock so SnapshotSelfFor includes active timed mutes.
	baseNow := time.Now().UnixMilli()
	*fixture.now = baseNow
	ctx := context.Background()

	created, command, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     fixture.memberID,
		Kind:       "voice",
		DurationMS: int64Ptr(60_000),
		Reason:     "flooding",
	})
	if err != nil || created.Version != 1 || command.CommandID <= 0 || fixture.state.Current().ModerationEpoch() != 1 {
		t.Fatalf("mute create = %+v command=%+v epoch=%d err=%v", created, command, fixture.state.Current().ModerationEpoch(), err)
	}
	if created.Scope != (realtime.ScopeDTO{Kind: "server"}) {
		t.Fatalf("created scope = %+v, want server without id", created.Scope)
	}
	if created.ExpiresAt == nil || *created.ExpiresAt != baseNow+60_000 {
		t.Fatalf("created expires_at = %v, want %d", created.ExpiresAt, baseNow+60_000)
	}
	assertModerationAndSelfEvents(t, fixture.publication, realtime.Scope{Type: "server"}, 1, fixture.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 1 || self.ActiveMutes[0].ID != created.ID || self.ActiveMutes[0].Kind != "voice" ||
			self.ActiveMutes[0].Scope != (realtime.ScopeDTO{Kind: "server"}) || self.ActiveMutes[0].ExpiresAt == nil || *self.ActiveMutes[0].ExpiresAt != baseNow+60_000 {
			t.Fatalf("create self.updated active_mutes = %+v", self.ActiveMutes)
		}
	})

	if _, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{
		Scope:  moderation.Scope{Type: "server"},
		UserID: fixture.memberID,
		Kind:   "voice",
	}); !errors.Is(err, moderation.ErrMuteExists) {
		t.Fatalf("duplicate mute = %v, want ErrMuteExists", err)
	}
	if _, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     fixture.memberID,
		Kind:       "text",
		DurationMS: int64Ptr(0),
	}); !errors.Is(err, moderation.ErrInvalidMute) {
		t.Fatalf("non-positive duration_ms = %v, want ErrInvalidMute", err)
	}

	muteID := fixture.muteID(t, created.ID)
	etag, err := realtime.NumericEntityETag("mute", muteID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if created.ETag != etag {
		t.Fatalf("created ETag = %q, want %q", created.ETag, etag)
	}
	reason := "continued flooding"
	if _, _, err := fixture.service.Update(ctx, fixture.adminID, muteID, `"stale"`, moderation.UpdateInput{Reason: &reason}); !errors.Is(err, moderation.ErrPreconditionFailed) {
		t.Fatalf("stale mute update = %v, want precondition failure", err)
	}
	if _, _, err := fixture.service.Update(ctx, fixture.adminID, muteID, etag, moderation.UpdateInput{}); !errors.Is(err, moderation.ErrInvalidMute) {
		t.Fatalf("empty mute update = %v, want ErrInvalidMute", err)
	}
	if _, _, err := fixture.service.Update(ctx, fixture.adminID, muteID, etag, moderation.UpdateInput{
		DurationMS:  int64Ptr(5_000),
		ClearExpiry: true,
	}); !errors.Is(err, moderation.ErrInvalidMute) {
		t.Fatalf("mutually exclusive duration_ms + clear_expiry = %v, want ErrInvalidMute", err)
	}

	// Update reason + relative duration_ms.
	updated, command, err := fixture.service.Update(ctx, fixture.adminID, muteID, etag, moderation.UpdateInput{
		DurationMS: int64Ptr(120_000),
		Reason:     &reason,
	})
	if err != nil || updated.Version != 2 || updated.Reason != reason || command.CommandID <= 0 || fixture.state.Current().ModerationEpoch() != 2 {
		t.Fatalf("mute update = %+v command=%+v epoch=%d err=%v", updated, command, fixture.state.Current().ModerationEpoch(), err)
	}
	if updated.ExpiresAt == nil || *updated.ExpiresAt != baseNow+120_000 {
		t.Fatalf("updated expires_at = %v, want %d", updated.ExpiresAt, baseNow+120_000)
	}
	assertModerationAndSelfEvents(t, fixture.publication, realtime.Scope{Type: "server"}, 2, fixture.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 1 || self.ActiveMutes[0].Reason != reason || self.ActiveMutes[0].ExpiresAt == nil || *self.ActiveMutes[0].ExpiresAt != baseNow+120_000 {
			t.Fatalf("update self.updated active_mutes = %+v", self.ActiveMutes)
		}
	})

	// Convert timed mute to permanent via clear_expiry.
	cleared, command, err := fixture.service.Update(ctx, fixture.adminID, muteID, updated.ETag, moderation.UpdateInput{ClearExpiry: true})
	if err != nil || cleared.Version != 3 || cleared.ExpiresAt != nil || command.CommandID <= 0 || fixture.state.Current().ModerationEpoch() != 3 {
		t.Fatalf("mute clear_expiry = %+v command=%+v epoch=%d err=%v", cleared, command, fixture.state.Current().ModerationEpoch(), err)
	}
	if sched, hasSched := fixture.state.Current().MuteExpiry(muteID); !hasSched || sched.Deadline != 0 || sched.Generation != 3 {
		t.Fatalf("clear_expiry MuteExpiry = (%+v, %t), want bumped generation 3 with deadline 0", sched, hasSched)
	}
	assertModerationAndSelfEvents(t, fixture.publication, realtime.Scope{Type: "server"}, 3, fixture.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 1 || self.ActiveMutes[0].ExpiresAt != nil {
			t.Fatalf("clear_expiry self.updated active_mutes = %+v", self.ActiveMutes)
		}
	})

	// Delete mute.
	if _, err := fixture.service.Delete(ctx, fixture.adminID, muteID, cleared.ETag); err != nil || fixture.state.Current().ModerationEpoch() != 4 {
		t.Fatalf("mute delete err=%v epoch=%d", err, fixture.state.Current().ModerationEpoch())
	}
	assertModerationAndSelfEvents(t, fixture.publication, realtime.Scope{Type: "server"}, 4, fixture.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 0 {
			t.Fatalf("delete self.updated active_mutes = %+v, want empty", self.ActiveMutes)
		}
	})

	if _, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{Scope: moderation.Scope{Type: "server"}, UserID: fixture.adminID, Kind: "text"}); !errors.Is(err, moderation.ErrRankProtected) {
		t.Fatalf("self mute = %v, want rank protected", err)
	}
	if _, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{Scope: moderation.Scope{Type: "server"}, UserID: fixture.ownerID, Kind: "text"}); !errors.Is(err, moderation.ErrRankProtected) {
		t.Fatalf("owner mute = %v, want rank protected", err)
	}
}

// TestMuteScopeVisibilityAndKeysetPagination verifies private scope hiding and
// keyset pagination ordered by ID ascending across multiple active mutes.
func TestMuteScopeVisibilityAndKeysetPagination(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	privateGroup, err := fixture.stores.Channels.CreateGroup(ctx, "Private", 1, "private")
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := fixture.state.BuildPersistentCandidate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}
	groupScope := moderation.Scope{Type: "group", ID: &privateGroup.ID}
	if _, err := fixture.service.List(fixture.adminID, groupScope, nil, "", 0, 50); !errors.Is(err, moderation.ErrTargetNotFound) {
		t.Fatalf("invisible scoped mute list = %v, want target not found", err)
	}
	if _, err := fixture.stores.Access.AddGroup(ctx, privateGroup.ID, store.AccessPrincipal{Type: "user", UserID: &fixture.adminID}); err != nil {
		t.Fatal(err)
	}
	candidate, err = fixture.state.BuildPersistentCandidate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}
	emptyPage, err := fixture.service.List(fixture.adminID, groupScope, nil, "", 0, 50)
	if err != nil || emptyPage.Total != 0 || emptyPage.Items == nil || len(emptyPage.Items) != 0 || emptyPage.NextCursor != nil {
		t.Fatalf("visible empty scoped mute list = %+v, err=%v", emptyPage, err)
	}

	// Create 3 distinct mutes in the group scope and paginate with limit=2.
	for _, kind := range []string{"text", "voice", "desktop_audio"} {
		m, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{
			Scope:  groupScope,
			UserID: fixture.memberID,
			Kind:   kind,
			Reason: "rule " + kind,
		})
		if err != nil {
			t.Fatal(err)
		}
		wantDTO := realtime.ScopeDTO{Kind: "group", ID: strconv.FormatInt(privateGroup.ID, 10)}
		if m.Scope != wantDTO {
			t.Fatalf("group mute scope = %+v, want %+v", m.Scope, wantDTO)
		}
	}

	page1, err := fixture.service.List(fixture.adminID, groupScope, nil, "", 0, 2)
	if err != nil || page1.Total != 3 || len(page1.Items) != 2 || page1.NextCursor == nil {
		t.Fatalf("page1 = %+v, err=%v", page1, err)
	}
	cursorID, hasCursor, err := api.DecodeIDCursor(*page1.NextCursor)
	if err != nil || !hasCursor {
		t.Fatalf("DecodeIDCursor(%q) = (%d, %t, %v)", *page1.NextCursor, cursorID, hasCursor, err)
	}
	page2, err := fixture.service.List(fixture.adminID, groupScope, nil, "", cursorID, 2)
	if err != nil || page2.Total != 3 || len(page2.Items) != 1 || page2.NextCursor != nil {
		t.Fatalf("page2 = %+v, err=%v", page2, err)
	}
	all := append(page1.Items, page2.Items...)
	if fixture.muteID(t, all[0].ID) >= fixture.muteID(t, all[1].ID) || fixture.muteID(t, all[1].ID) >= fixture.muteID(t, all[2].ID) {
		t.Fatalf("paginated mutes not strictly ascending by ID: %+v", all)
	}

	filtered, err := fixture.service.List(fixture.adminID, groupScope, &fixture.memberID, "voice", 0, 50)
	if err != nil || filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].Kind != "voice" || filtered.NextCursor != nil {
		t.Fatalf("filtered list = %+v, err=%v", filtered, err)
	}
}

// TestMuteExpiryUsesPublishedGeneration verifies that a relative-duration mute
// expires at server_now + duration_ms under its published generation and emits
// consolidated moderation.updated + flat self.updated events.
func TestMuteExpiryUsesPublishedGeneration(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	created, _, err := fixture.service.Create(ctx, fixture.adminID, moderation.CreateInput{
		Scope:      moderation.Scope{Type: "server"},
		UserID:     fixture.memberID,
		Kind:       "text",
		DurationMS: int64Ptr(1_000),
	})
	if err != nil {
		t.Fatal(err)
	}
	wantExpiresAt := int64(2_000)
	if created.ExpiresAt == nil || *created.ExpiresAt != wantExpiresAt {
		t.Fatalf("created expires_at = %v, want %d", created.ExpiresAt, wantExpiresAt)
	}
	muteID := fixture.muteID(t, created.ID)
	schedule, exists := fixture.state.Current().MuteExpiry(muteID)
	if !exists || schedule.Generation != 1 || schedule.Deadline != wantExpiresAt {
		t.Fatalf("mute expiry schedule = %+v, exists=%t", schedule, exists)
	}
	*fixture.now = wantExpiresAt
	if err := fixture.service.Expire(ctx, muteID, schedule.Generation, schedule.Deadline); err != nil {
		t.Fatal(err)
	}
	if _, exists := fixture.state.Current().Mute(muteID); exists || fixture.state.Current().ModerationEpoch() != 2 {
		t.Fatalf("expired mute state exists=%t epoch=%d", exists, fixture.state.Current().ModerationEpoch())
	}
	assertModerationAndSelfEvents(t, fixture.publication, realtime.Scope{Type: "server"}, 2, fixture.memberID, func(self realtime.SnapshotSelf) {
		if len(self.ActiveMutes) != 0 {
			t.Fatalf("expired self.updated active_mutes = %+v, want empty", self.ActiveMutes)
		}
	})
}

// TestModerationHTTPHandlersProtocolV2EnvelopesPaginationAndValidation verifies
// all /api/v2/servers/:server_id/mutes endpoints: uniform ScopeDTO JSON and
// scope_kind/scope_id query encoding, relative duration_ms and clear_expiry,
// integer Version, keyset pagination, durable idempotency, absence of legacy
// state response headers, disjoint envelopes, and exact validation field attribution.
func TestModerationHTTPHandlersProtocolV2EnvelopesPaginationAndValidation(t *testing.T) {
	fixture := newFixture(t)
	ctx := context.Background()
	group, err := fixture.stores.Channels.CreateGroup(ctx, "ModGroup", 1, "public")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := fixture.stores.Channels.Create(ctx, store.ChannelInput{
		GroupID:    &group.ID,
		Name:       "ModVoice",
		Mode:       "voice",
		Visibility: "public",
		Capacity:   4,
		Position:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := fixture.state.BuildPersistentCandidate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.publication.Commit(realtime.PublicationRequest{Candidate: candidate}); err != nil {
		t.Fatal(err)
	}

	app := newModerationEcho(fixture.service, fixture.adminID)
	memberIDStr := strconv.FormatInt(fixture.memberID, 10)
	groupIDStr := strconv.FormatInt(group.ID, 10)
	channelIDStr := strconv.FormatInt(ch.ID, 10)

	// 1. POST server mute with duration_ms -> 201, ETag, ScopeDTO omits id, integer version.
	createBody := `{"scope":{"kind":"server"},"user_id":"` + memberIDStr + `","kind":"voice","duration_ms":30000,"reason":"loud mic"}`
	createRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes", createBody, map[string]string{
		"Idempotency-Key": "mod-create-server-0001",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST server mute status = %d, body = %s", createRec.Code, createRec.Body.String())
	}
	assertNoLegacyHeaders(t, createRec)
	var rawCreate struct {
		Code string `json:"code"`
		Data struct {
			ID        string         `json:"id"`
			Scope     map[string]any `json:"scope"`
			Version   any            `json:"version"`
			ExpiresAt *int64         `json:"expires_at"`
			ETag      string         `json:"etag"`
		} `json:"data"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &rawCreate); err != nil {
		t.Fatal(err)
	}
	if rawCreate.Code != api.CodeOK || rawCreate.Data.Scope["kind"] != "server" {
		t.Fatalf("raw create body = %s", createRec.Body.String())
	}
	if _, hasScopeID := rawCreate.Data.Scope["id"]; hasScopeID {
		t.Fatalf("server scope must omit id field: %+v", rawCreate.Data.Scope)
	}
	if verNum, ok := rawCreate.Data.Version.(float64); !ok || verNum != 1 {
		t.Fatalf("mute version must be JSON integer 1, got %T(%v)", rawCreate.Data.Version, rawCreate.Data.Version)
	}
	if rawCreate.Data.ExpiresAt == nil || *rawCreate.Data.ExpiresAt != 31_000 {
		t.Fatalf("server mute expires_at = %v, want 31000", rawCreate.Data.ExpiresAt)
	}
	if createRec.Header().Get("ETag") != rawCreate.Data.ETag {
		t.Fatalf("ETag header = %q, body etag = %q", createRec.Header().Get("ETag"), rawCreate.Data.ETag)
	}

	// Durable replay returns identical 201 + ETag + body; payload mismatch returns 409 request.idempotency_mismatch.
	replayRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes", createBody, map[string]string{
		"Idempotency-Key": "mod-create-server-0001",
	})
	if replayRec.Code != http.StatusCreated || replayRec.Header().Get("ETag") != rawCreate.Data.ETag || replayRec.Body.String() != createRec.Body.String() {
		t.Fatalf("durable replay = status:%d etag:%q body:%s", replayRec.Code, replayRec.Header().Get("ETag"), replayRec.Body.String())
	}
	mismatchRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes",
		`{"scope":{"kind":"server"},"user_id":"`+memberIDStr+`","kind":"text","reason":"diff"}`,
		map[string]string{"Idempotency-Key": "mod-create-server-0001"},
	)
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("idempotency mismatch status = %d, body = %s", mismatchRec.Code, mismatchRec.Body.String())
	}
	assertModErrorEnvelope(t, mismatchRec, api.CodeIdempotencyMismatch, false)

	// Duplicate active mute -> 409 moderation.mute_conflict.
	dupRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes", createBody, map[string]string{
		"Idempotency-Key": "mod-create-dup-0000001",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate mute status = %d, body = %s", dupRec.Code, dupRec.Body.String())
	}
	assertModErrorEnvelope(t, dupRec, api.CodeMuteConflict, false)

	// Create two more server mutes (text, desktop_audio) plus group & channel mutes.
	for i, kind := range []string{"text", "desktop_audio"} {
		rec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes",
			`{"scope":{"kind":"server"},"user_id":"`+memberIDStr+`","kind":"`+kind+`","reason":"r"}`,
			map[string]string{"Idempotency-Key": "mod-create-extra-0000" + strconv.Itoa(i)},
		)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %s mute status = %d, body = %s", kind, rec.Code, rec.Body.String())
		}
	}
	groupMuteRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes",
		`{"scope":{"kind":"group","id":"`+groupIDStr+`"},"user_id":"`+memberIDStr+`","kind":"voice"}`,
		map[string]string{"Idempotency-Key": "mod-create-group-00001"},
	)
	if groupMuteRec.Code != http.StatusCreated {
		t.Fatalf("create group mute status = %d, body = %s", groupMuteRec.Code, groupMuteRec.Body.String())
	}
	chanMuteRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes",
		`{"scope":{"kind":"channel","id":"`+channelIDStr+`"},"user_id":"`+memberIDStr+`","kind":"text"}`,
		map[string]string{"Idempotency-Key": "mod-create-chan-000001"},
	)
	if chanMuteRec.Code != http.StatusCreated {
		t.Fatalf("create channel mute status = %d, body = %s", chanMuteRec.Code, chanMuteRec.Body.String())
	}

	// 2. GET /mutes keyset pagination using scope_kind & scope_id query params.
	listPage1Rec := doModJSON(t, app, http.MethodGet, moderationServerBase+"/mutes?scope_kind=server&limit=2", "", nil)
	if listPage1Rec.Code != http.StatusOK {
		t.Fatalf("GET mutes page1 status = %d, body = %s", listPage1Rec.Code, listPage1Rec.Body.String())
	}
	assertNoLegacyHeaders(t, listPage1Rec)
	var page1 api.Page[moderation.MuteResponse]
	decodeModSuccessData(t, listPage1Rec, &page1)
	if page1.Total != 3 || len(page1.Items) != 2 || page1.NextCursor == nil {
		t.Fatalf("GET mutes page1 = %+v", page1)
	}
	listPage2Rec := doModJSON(t, app, http.MethodGet, moderationServerBase+"/mutes?scope_kind=server&limit=2&cursor="+*page1.NextCursor, "", nil)
	if listPage2Rec.Code != http.StatusOK {
		t.Fatalf("GET mutes page2 status = %d, body = %s", listPage2Rec.Code, listPage2Rec.Body.String())
	}
	var page2 api.Page[moderation.MuteResponse]
	decodeModSuccessData(t, listPage2Rec, &page2)
	if page2.Total != 3 || len(page2.Items) != 1 || page2.NextCursor != nil {
		t.Fatalf("GET mutes page2 = %+v", page2)
	}

	// Query group & channel scopes with scope_kind + scope_id.
	groupListRec := doModJSON(t, app, http.MethodGet, moderationServerBase+"/mutes?scope_kind=group&scope_id="+groupIDStr, "", nil)
	var groupPage api.Page[moderation.MuteResponse]
	decodeModSuccessData(t, groupListRec, &groupPage)
	if groupPage.Total != 1 || groupPage.Items[0].Scope != (realtime.ScopeDTO{Kind: "group", ID: groupIDStr}) {
		t.Fatalf("GET group mutes = %+v", groupPage)
	}
	chanListRec := doModJSON(t, app, http.MethodGet, moderationServerBase+"/mutes?scope_kind=channel&scope_id="+channelIDStr, "", nil)
	var chanPage api.Page[moderation.MuteResponse]
	decodeModSuccessData(t, chanListRec, &chanPage)
	if chanPage.Total != 1 || chanPage.Items[0].Scope != (realtime.ScopeDTO{Kind: "channel", ID: channelIDStr}) {
		t.Fatalf("GET channel mutes = %+v", chanPage)
	}

	// 3. PATCH with duration_ms, then clear_expiry, then DELETE.
	patch1Rec := doModJSON(t, app, http.MethodPatch, moderationServerBase+"/mutes/"+rawCreate.Data.ID,
		`{"duration_ms":90000,"reason":"extended"}`,
		map[string]string{"If-Match": rawCreate.Data.ETag, "Idempotency-Key": "mod-patch-dur-00000001"},
	)
	if patch1Rec.Code != http.StatusOK {
		t.Fatalf("PATCH duration_ms status = %d, body = %s", patch1Rec.Code, patch1Rec.Body.String())
	}
	assertNoLegacyHeaders(t, patch1Rec)
	var patched1 moderation.MuteResponse
	decodeModSuccessData(t, patch1Rec, &patched1)
	if patched1.Version != 2 || patched1.ExpiresAt == nil || *patched1.ExpiresAt != 91_000 || patched1.Reason != "extended" {
		t.Fatalf("patched1 = %+v", patched1)
	}

	patch2Rec := doModJSON(t, app, http.MethodPatch, moderationServerBase+"/mutes/"+rawCreate.Data.ID,
		`{"clear_expiry":true}`,
		map[string]string{"If-Match": patched1.ETag, "Idempotency-Key": "mod-patch-clear-000001"},
	)
	if patch2Rec.Code != http.StatusOK {
		t.Fatalf("PATCH clear_expiry status = %d, body = %s", patch2Rec.Code, patch2Rec.Body.String())
	}
	var patched2 moderation.MuteResponse
	decodeModSuccessData(t, patch2Rec, &patched2)
	if patched2.Version != 3 || patched2.ExpiresAt != nil {
		t.Fatalf("patched2 = %+v", patched2)
	}

	// Stale If-Match -> 412; missing If-Match -> 428; owner target -> 403 rbac.protected_target.
	staleRec := doModJSON(t, app, http.MethodPatch, moderationServerBase+"/mutes/"+rawCreate.Data.ID,
		`{"reason":"stale"}`,
		map[string]string{"If-Match": rawCreate.Data.ETag, "Idempotency-Key": "mod-patch-stale-000001"},
	)
	if staleRec.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale patch status = %d, body = %s", staleRec.Code, staleRec.Body.String())
	}
	assertModErrorEnvelope(t, staleRec, api.CodePreconditionFailed, false)

	missingMatchRec := doModJSON(t, app, http.MethodPatch, moderationServerBase+"/mutes/"+rawCreate.Data.ID,
		`{"reason":"no-if-match"}`,
		map[string]string{"Idempotency-Key": "mod-patch-nomatch-0001"},
	)
	if missingMatchRec.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing If-Match status = %d, body = %s", missingMatchRec.Code, missingMatchRec.Body.String())
	}
	assertModErrorEnvelope(t, missingMatchRec, api.CodePreconditionRequired, false)

	ownerMuteRec := doModJSON(t, app, http.MethodPost, moderationServerBase+"/mutes",
		`{"scope":{"kind":"server"},"user_id":"`+strconv.FormatInt(fixture.ownerID, 10)+`","kind":"text"}`,
		map[string]string{"Idempotency-Key": "mod-create-owner-00001"},
	)
	if ownerMuteRec.Code != http.StatusForbidden {
		t.Fatalf("owner mute status = %d, body = %s", ownerMuteRec.Code, ownerMuteRec.Body.String())
	}
	assertModErrorEnvelope(t, ownerMuteRec, api.CodeProtectedTarget, false)

	// DELETE mute -> 204 No Content, then deleting again -> 404 moderation.mute_not_found.
	delRec := doModJSON(t, app, http.MethodDelete, moderationServerBase+"/mutes/"+rawCreate.Data.ID, "", map[string]string{
		"If-Match":        patched2.ETag,
		"Idempotency-Key": "mod-delete-valid-00001",
	})
	if delRec.Code != http.StatusNoContent || delRec.Body.Len() != 0 {
		t.Fatalf("DELETE mute status = %d, body = %q", delRec.Code, delRec.Body.String())
	}
	assertNoLegacyHeaders(t, delRec)

	notFoundRec := doModJSON(t, app, http.MethodDelete, moderationServerBase+"/mutes/"+rawCreate.Data.ID, "", map[string]string{
		"If-Match":        patched2.ETag,
		"Idempotency-Key": "mod-delete-missing-001",
	})
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing mute status = %d, body = %s", notFoundRec.Code, notFoundRec.Body.String())
	}
	assertModErrorEnvelope(t, notFoundRec, api.CodeMuteNotFound, false)

	// 4. Exact validation field attribution table (Protocol v2 §2.1).
	validationCases := []struct {
		name      string
		method    string
		path      string
		body      string
		headers   map[string]string
		wantField string
	}{
		{
			name:      "list missing scope_kind",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes",
			wantField: "scope_kind",
		},
		{
			name:      "list invalid scope_kind",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=tenant",
			wantField: "scope_kind",
		},
		{
			name:      "list server scope rejects scope_id",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=server&scope_id=123",
			wantField: "scope_id",
		},
		{
			name:      "list group scope requires scope_id",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=group",
			wantField: "scope_id",
		},
		{
			name:      "list group scope invalid scope_id",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=group&scope_id=abc",
			wantField: "scope_id",
		},
		{
			name:      "list invalid limit",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=server&limit=101",
			wantField: "limit",
		},
		{
			name:      "list invalid cursor attributed to cursor not limit",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=server&cursor=not-a-cursor",
			wantField: "cursor",
		},
		{
			name:      "list invalid user_id",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=server&user_id=bad",
			wantField: "user_id",
		},
		{
			name:      "list invalid kind",
			method:    http.MethodGet,
			path:      moderationServerBase + "/mutes?scope_kind=server&kind=video",
			wantField: "kind",
		},
		{
			name:      "create invalid idempotency key",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"server"},"user_id":"` + memberIDStr + `","kind":"text"}`,
			headers:   map[string]string{"Idempotency-Key": "short"},
			wantField: "Idempotency-Key",
		},
		{
			name:      "create server scope rejects scope.id",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"server","id":"123"},"user_id":"` + memberIDStr + `","kind":"text"}`,
			headers:   map[string]string{"Idempotency-Key": "mod-val-scope-id-00001"},
			wantField: "scope.id",
		},
		{
			name:      "create channel scope requires scope.id",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"channel"},"user_id":"` + memberIDStr + `","kind":"text"}`,
			headers:   map[string]string{"Idempotency-Key": "mod-val-chan-noid-0001"},
			wantField: "scope.id",
		},
		{
			name:      "create invalid user_id",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"server"},"user_id":"not-a-snowflake","kind":"text"}`,
			headers:   map[string]string{"Idempotency-Key": "mod-val-userid-000001"},
			wantField: "user_id",
		},
		{
			name:      "create zero duration_ms",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"server"},"user_id":"` + memberIDStr + `","kind":"text","duration_ms":0}`,
			headers:   map[string]string{"Idempotency-Key": "mod-val-zero-dur-00001"},
			wantField: "duration_ms",
		},
		{
			name:      "create negative duration_ms",
			method:    http.MethodPost,
			path:      moderationServerBase + "/mutes",
			body:      `{"scope":{"kind":"server"},"user_id":"` + memberIDStr + `","kind":"text","duration_ms":-5}`,
			headers:   map[string]string{"Idempotency-Key": "mod-val-neg-dur-000001"},
			wantField: "duration_ms",
		},
		{
			name:      "patch invalid path id",
			method:    http.MethodPatch,
			path:      moderationServerBase + "/mutes/bad-id",
			body:      `{"reason":"x"}`,
			headers:   map[string]string{"If-Match": `"mute:1:1"`, "Idempotency-Key": "mod-val-patch-id-00001"},
			wantField: "id",
		},
		{
			name:      "patch malformed If-Match",
			method:    http.MethodPatch,
			path:      moderationServerBase + "/mutes/" + page1.Items[0].ID,
			body:      `{"reason":"x"}`,
			headers:   map[string]string{"If-Match": `W/"weak"`, "Idempotency-Key": "mod-val-ifmatch-000001"},
			wantField: "If-Match",
		},
		{
			name:      "patch empty body attributed to body",
			method:    http.MethodPatch,
			path:      moderationServerBase + "/mutes/" + page1.Items[0].ID,
			body:      `{}`,
			headers:   map[string]string{"If-Match": page1.Items[0].ETag, "Idempotency-Key": "mod-val-empty-body-001"},
			wantField: "body",
		},
		{
			name:      "patch clear_expiry combined with duration_ms",
			method:    http.MethodPatch,
			path:      moderationServerBase + "/mutes/" + page1.Items[0].ID,
			body:      `{"duration_ms":1000,"clear_expiry":true}`,
			headers:   map[string]string{"If-Match": page1.Items[0].ETag, "Idempotency-Key": "mod-val-both-exp-00001"},
			wantField: "clear_expiry",
		},
		{
			name:      "patch zero duration_ms",
			method:    http.MethodPatch,
			path:      moderationServerBase + "/mutes/" + page1.Items[0].ID,
			body:      `{"duration_ms":0}`,
			headers:   map[string]string{"If-Match": page1.Items[0].ETag, "Idempotency-Key": "mod-val-patch-dur0-001"},
			wantField: "duration_ms",
		},
		{
			name:      "delete invalid path id",
			method:    http.MethodDelete,
			path:      moderationServerBase + "/mutes/not-numeric",
			headers:   map[string]string{"If-Match": `"mute:1:1"`, "Idempotency-Key": "mod-val-del-id-0000001"},
			wantField: "id",
		},
	}

	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doModJSON(t, app, tc.method, tc.path, tc.body, tc.headers)
			assertModValidationField(t, rec, tc.wantField)
		})
	}
}

func newModerationEcho(svc *moderation.Service, actorID int64) *echo.Echo {
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = api.NewErrorHandler(slog.New(slog.NewTextHandler(io.Discard, nil)))
	app.Use(rbacecho.AuthN(func(*echo.Context) (*rbac.Principal, error) {
		return &rbac.Principal{UserID: actorID}, nil
	}))
	srv := app.Group("/api/v2/servers/:server_id")
	srv.GET("/mutes", moderation.ListHandler(svc))
	srv.POST("/mutes", moderation.CreateHandler(svc))
	srv.PATCH("/mutes/:id", moderation.UpdateHandler(svc))
	srv.DELETE("/mutes/:id", moderation.DeleteHandler(svc))
	return app
}

func doModJSON(t *testing.T, app *echo.Echo, method, path, body string, headers map[string]string) *httptest.ResponseRecorder {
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

func decodeModSuccessData(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal success envelope %s: %v", rec.Body.String(), err)
	}
	if string(raw["code"]) != `"`+api.CodeOK+`"` {
		t.Fatalf("success code = %s, body = %s", raw["code"], rec.Body.String())
	}
	if _, hasMsg := raw["message"]; hasMsg {
		t.Fatalf("success envelope must omit message: %s", rec.Body.String())
	}
	if _, hasRetry := raw["retryable"]; hasRetry {
		t.Fatalf("success envelope must omit retryable: %s", rec.Body.String())
	}
	if err := json.Unmarshal(raw["data"], dst); err != nil {
		t.Fatalf("unmarshal success data %s: %v", raw["data"], err)
	}
}

func assertModErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder, wantCode string, wantRetryable bool) {
	t.Helper()
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("unmarshal error envelope %s: %v", rec.Body.String(), err)
	}
	if raw["code"] != wantCode {
		t.Fatalf("error code = %v, want %q; body = %s", raw["code"], wantCode, rec.Body.String())
	}
	if _, hasData := raw["data"]; hasData {
		t.Fatalf("error envelope must omit data: %s", rec.Body.String())
	}
	if retryable, ok := raw["retryable"].(bool); !ok || retryable != wantRetryable {
		t.Fatalf("error retryable = %v, want %t; body = %s", raw["retryable"], wantRetryable, rec.Body.String())
	}
	if msg, _ := raw["message"].(string); msg == "" {
		t.Fatalf("error message must be non-empty: %s", rec.Body.String())
	}
}

func assertModValidationField(t *testing.T, rec *httptest.ResponseRecorder, wantField string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("validation status = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
	assertModErrorEnvelope(t, rec, api.CodeInvalidParameters, false)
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

// assertModerationAndSelfEvents verifies the tail [moderation.updated, self.updated]
// pair emitted by every Protocol v2 moderation mutation or expiry.
func assertModerationAndSelfEvents(t *testing.T, publication *realtime.StatePublication, wantScope realtime.Scope, wantEpoch uint64, targetUserID int64, checkSelf func(realtime.SnapshotSelf)) {
	t.Helper()
	events := publication.Capture().Events
	if len(events) < 2 {
		t.Fatalf("events len = %d, want >= 2", len(events))
	}
	modEv := events[len(events)-2]
	selfEv := events[len(events)-1]
	if modEv.EventType != "moderation.updated" || modEv.Scope != wantScope {
		t.Fatalf("moderation event = %+v, want moderation.updated at %+v", modEv, wantScope)
	}
	var rawMod map[string]any
	if err := json.Unmarshal(modEv.Data, &rawMod); err != nil {
		t.Fatalf("unmarshal raw moderation.updated %s: %v", modEv.Data, err)
	}
	if _, leakedReason := rawMod["reason"]; leakedReason {
		t.Fatalf("moderation.updated must not leak reason: %s", modEv.Data)
	}
	if _, leakedUser := rawMod["user_id"]; leakedUser {
		t.Fatalf("moderation.updated must not leak user_id: %s", modEv.Data)
	}
	if epochNum, ok := rawMod["moderation_epoch"].(float64); !ok || uint64(epochNum) != wantEpoch {
		t.Fatalf("moderation.updated moderation_epoch must be JSON integer %d, got %T(%v); body=%s", wantEpoch, rawMod["moderation_epoch"], rawMod["moderation_epoch"], modEv.Data)
	}
	var modPayload struct {
		Scope           realtime.ScopeDTO `json:"scope"`
		ModerationEpoch uint64            `json:"moderation_epoch"`
	}
	if err := json.Unmarshal(modEv.Data, &modPayload); err != nil {
		t.Fatal(err)
	}
	if modPayload.Scope != realtime.ScopeToDTO(wantScope) || modPayload.ModerationEpoch != wantEpoch {
		t.Fatalf("moderation.updated payload = %+v, want scope=%+v epoch=%d", modPayload, realtime.ScopeToDTO(wantScope), wantEpoch)
	}

	if selfEv.EventType != "self.updated" || selfEv.Scope != (realtime.Scope{Type: "server"}) ||
		selfEv.DeliveryPolicy != realtime.StateDeliveryUserTargeted || selfEv.RecipientUserID != targetUserID {
		t.Fatalf("self.updated metadata = %+v, want user-targeted for %d", selfEv, targetUserID)
	}
	var self realtime.SnapshotSelf
	if err := json.Unmarshal(selfEv.Data, &self); err != nil {
		t.Fatalf("unmarshal flat self.updated %s: %v", selfEv.Data, err)
	}
	if self.UserID != strconv.FormatInt(targetUserID, 10) || self.AuthSource != "local" {
		t.Fatalf("self.updated identity = %+v", self)
	}
	if checkSelf != nil {
		checkSelf(self)
	}
}

func int64Ptr(v int64) *int64 { return &v }

type fixture struct {
	stores      *store.Stores
	service     *moderation.Service
	state       *realtime.StateStore
	publication *realtime.StatePublication
	ownerID     int64
	adminID     int64
	memberID    int64
	now         *int64
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	ctx := context.Background()
	conn, err := store.Open(filepath.Join(t.TempDir(), "moderation.db"))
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
	now := int64(1_000)
	stores := store.New(conn, idGen, func() int64 { return now })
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
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), func() int64 { return now })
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
	requestSigner, err := realtime.NewRequestIdentitySigner([]byte(strings.Repeat("m", 32)))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(stores, requestSigner)
	if err != nil {
		t.Fatal(err)
	}
	service.SetDurableIdempotency(durable)
	return fixture{stores: stores, service: service, state: state, publication: publication, ownerID: owner.ID, adminID: admin.ID, memberID: member.ID, now: &now}
}

func (f fixture) muteID(t *testing.T, raw string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("invalid mute ID %q", raw)
	}
	return id
}

type principalMutations struct{ mu sync.Mutex }

func (m *principalMutations) LockMutation(...int64) func() {
	m.mu.Lock()
	return m.mu.Unlock
}
