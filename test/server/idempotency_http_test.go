package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/server"
)

// TestAccountMutationsRequireAndReplayDurably covers 1-RTT registration replay
// (re-issuing fresh tokens for the same user without storing secrets) and
// sequenced account profile mutations.
func TestAccountMutationsRequireAndReplayDurably(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	missing := httptest.NewRequest(http.MethodPost, "/api/v2/auth/local/register", strings.NewReader(`{"username":"missing","password":"secret123","device_id":"dev-m"}`))
	missing.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	missingRec := httptest.NewRecorder()
	app.Echo().ServeHTTP(missingRec, missing)
	if missingRec.Code != http.StatusBadRequest || decode(t, missingRec)["code"] != "request.invalid_parameters" {
		t.Fatalf("missing account key = %d %s", missingRec.Code, missingRec.Body.String())
	}

	registerBody := `{"username":"account-idem","password":"secret123","nickname":"First","device_id":"dev-idem"}`
	registerFirst := postJSONIdempotency(t, app, "/api/v2/auth/local/register", "account-register-0001", registerBody)
	registerReplay := postJSONIdempotency(t, app, "/api/v2/auth/local/register", "account-register-0001", registerBody)
	if registerFirst.Code != http.StatusCreated || registerReplay.Code != http.StatusCreated {
		t.Fatalf("register codes = (%d, %d)", registerFirst.Code, registerReplay.Code)
	}
	firstData := dataOf(t, registerFirst)
	replayData := dataOf(t, registerReplay)
	firstUser, _ := firstData["user"].(map[string]any)
	replayUser, _ := replayData["user"].(map[string]any)
	if firstUser["id"] == "" || replayUser["id"] != firstUser["id"] {
		t.Fatalf("register replay user mismatch: first=%+v replay=%+v", firstUser, replayUser)
	}
	if replayData["refresh_token"] == "" || replayData["refresh_token"] == firstData["refresh_token"] {
		t.Fatalf("register durable replay must mint fresh session tokens")
	}

	profileBody := `{"nickname":"Second"}`
	profileHeaders := http.Header{"Idempotency-Key": {"account-profile-0001"}}
	profileFirst := requestTokenWithHeaders(t, app, http.MethodPatch, "/api/v2/me", ownerToken, profileBody, profileHeaders)
	profileReplay := requestTokenWithHeaders(t, app, http.MethodPatch, "/api/v2/me", ownerToken, profileBody, profileHeaders)
	assertSameCommandReplay(t, profileFirst, profileReplay)
}

// TestStepSixMutationsRequireAndReplayDurably exercises the shared durable
// command path through channel, tagged ACL, single-ETag grant_parent,
// moderation, and RBAC control mutations.
func TestStepSixMutationsRequireAndReplayDurably(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	missing := httptest.NewRequest(http.MethodPost, serverPath(app, "/groups"), strings.NewReader(`{"name":"Missing","position":1,"visibility":"public"}`))
	missing.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	missing.Header.Set(echo.HeaderAuthorization, "Bearer "+ownerToken)
	missingRec := httptest.NewRecorder()
	app.Echo().ServeHTTP(missingRec, missing)
	if missingRec.Code != http.StatusBadRequest {
		t.Fatalf("missing key status = %d, body = %s", missingRec.Code, missingRec.Body.String())
	}
	if code := decode(t, missingRec)["code"]; code != "request.invalid_parameters" {
		t.Fatalf("missing key code = %v, want request.invalid_parameters", code)
	}

	groupBody := `{"name":"Idempotent","position":1,"visibility":"public"}`
	groupFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/groups"), ownerToken, groupBody, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	groupReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/groups"), ownerToken, groupBody, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	assertSameCommandReplay(t, groupFirst, groupReplay)
	groupID, ok := dataOf(t, groupFirst)["id"].(string)
	if !ok || groupID == "" {
		t.Fatalf("group response = %s", groupFirst.Body.String())
	}
	groupMismatch := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/groups"), ownerToken, `{"name":"Other","position":1,"visibility":"public"}`, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	if groupMismatch.Code != http.StatusConflict || decode(t, groupMismatch)["code"] != "request.idempotency_mismatch" {
		t.Fatalf("group key mismatch = %d %s", groupMismatch.Code, groupMismatch.Body.String())
	}

	memberID := registerForIdempotency(t, app, "idemmember")
	groupAccess := getToken(t, app, serverPath(app, "/groups/"+groupID+"/access"), ownerToken)
	groupETag := groupAccess.Header().Get("ETag")
	if groupETag == "" {
		t.Fatal("group access response omitted ETag")
	}
	accessBody := `{"principal":{"kind":"role","role_key":"member"}}`
	accessHeaders := http.Header{"Idempotency-Key": {"step6-acl-group-001"}, "If-Match": {groupETag}}
	accessFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/groups/"+groupID+"/access"), ownerToken, accessBody, accessHeaders)
	accessReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/groups/"+groupID+"/access"), ownerToken, accessBody, accessHeaders)
	assertSameCommandReplay(t, accessFirst, accessReplay)
	if accessFirst.Header().Get("ETag") == "" {
		t.Fatal("group ACL response omitted replayable ETag")
	}

	channelBody := `{"group_id":"` + groupID + `","name":"Idempotent Voice","mode":"voice","temporary":false,"visibility":"public","capacity":8,"position":1,"pinned":false}`
	channelFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/channels"), ownerToken, channelBody, http.Header{"Idempotency-Key": {"step6-channel-0001"}})
	channelID, ok := dataOf(t, channelFirst)["id"].(string)
	if !ok || channelID == "" {
		t.Fatalf("channel response = %s", channelFirst.Body.String())
	}
	channelGet := getToken(t, app, serverPath(app, "/channels/"+channelID), ownerToken)
	channelETag := channelGet.Header().Get("ETag")
	channelACLBody := `{"principal":{"kind":"role","role_key":"member"},"grant_parent":true}`
	channelACLHeaders := http.Header{"Idempotency-Key": {"step6-acl-channel001"}, "If-Match": {channelETag}}
	channelACLFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/channels/"+channelID+"/access"), ownerToken, channelACLBody, channelACLHeaders)
	channelACLReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/channels/"+channelID+"/access"), ownerToken, channelACLBody, channelACLHeaders)
	assertSameCommandReplay(t, channelACLFirst, channelACLReplay)
	if _, hasParentETag := dataOf(t, channelACLFirst)["parent_etag"]; hasParentETag {
		t.Fatalf("Protocol v2 channel ACL response must not contain parent_etag: %s", channelACLFirst.Body.String())
	}

	muteBody := `{"scope":{"kind":"server"},"user_id":"` + memberID + `","kind":"text","reason":"test"}`
	muteFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/mutes"), ownerToken, muteBody, http.Header{"Idempotency-Key": {"step6-mute-create001"}})
	muteReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/mutes"), ownerToken, muteBody, http.Header{"Idempotency-Key": {"step6-mute-create001"}})
	assertSameCommandReplay(t, muteFirst, muteReplay)

	roleBody := `{"key":"helper","display_name":"Helper","rank":10}`
	roleFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/roles"), ownerToken, roleBody, http.Header{"Idempotency-Key": {"step6-role-create001"}})
	roleReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/roles"), ownerToken, roleBody, http.Header{"Idempotency-Key": {"step6-role-create001"}})
	assertSameCommandReplay(t, roleFirst, roleReplay)

	bindingBody := `{"user_id":"` + memberID + `","role_key":"helper","scope":{"kind":"server"}}`
	bindingFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/bindings"), ownerToken, bindingBody, http.Header{"Idempotency-Key": {"step6-binding-create"}})
	bindingReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/bindings"), ownerToken, bindingBody, http.Header{"Idempotency-Key": {"step6-binding-create"}})
	assertSameCommandReplay(t, bindingFirst, bindingReplay)

	cfgResp := getToken(t, app, serverPath(app, "/rbac/config?scope_kind=server"), ownerToken)
	configETag := cfgResp.Header().Get("ETag")
	resetHeaders := http.Header{"Idempotency-Key": {"step6-config-reset01"}, "If-Match": {configETag}}
	resetBody := `{"scope":{"kind":"server"}}`
	resetFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/config/reset"), ownerToken, resetBody, resetHeaders)
	resetReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/config/reset"), ownerToken, resetBody, resetHeaders)
	assertSameCommandReplay(t, resetFirst, resetReplay)
	if resetFirst.Header().Get("ETag") == "" {
		t.Fatal("config response omitted replayable ETag")
	}

	transferBody := `{"target_user_id":"` + memberID + `"}`
	transferFirst := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/owner/transfer"), ownerToken, transferBody, http.Header{"Idempotency-Key": {"step6-owner-transfer"}})
	transferReplay := requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/owner/transfer"), ownerToken, transferBody, http.Header{"Idempotency-Key": {"step6-owner-transfer"}})
	assertSameCommandReplay(t, transferFirst, transferReplay)
}

// TestDurableCommandReplayAfterRestart ensures an HTTP replay returns the exact
// status, envelope, and ETag across process restart without any X-Zephyr-* headers.
func TestDurableCommandReplayAfterRestart(t *testing.T) {
	dir := t.TempDir()
	firstApp := newAppAt(t, dir)
	_, token := activateAdmin(t, firstApp)
	body := `{"name":"Restart","position":1,"visibility":"public"}`
	headers := http.Header{"Idempotency-Key": {"step6-restart-group"}}
	first := requestTokenWithHeaders(t, firstApp, http.MethodPost, serverPath(firstApp, "/groups"), token, body, headers)
	if first.Code != http.StatusCreated {
		t.Fatalf("first command = %d %s", first.Code, first.Body.String())
	}
	if err := firstApp.Close(); err != nil {
		t.Fatal(err)
	}

	secondApp := newAppAt(t, dir)
	replay := requestTokenWithHeaders(t, secondApp, http.MethodPost, serverPath(secondApp, "/groups"), token, body, headers)
	assertSameCommandReplay(t, first, replay)
}

// TestConcurrentStepSixRetriesCompleteAsOneCommand ensures requests that pass
// their first lookup together are rechecked by the sequenced command path.
func TestConcurrentStepSixRetriesCompleteAsOneCommand(t *testing.T) {
	app := newTestApp(t)
	_, token := activateAdmin(t, app)
	const attempts = 16
	body := `{"name":"Concurrent","position":1,"visibility":"public"}`
	results := make(chan *httptest.ResponseRecorder, attempts)
	start := make(chan struct{})
	var group sync.WaitGroup
	for range attempts {
		group.Go(func() {
			<-start
			req := httptest.NewRequest(http.MethodPost, serverPath(app, "/groups"), strings.NewReader(body))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
			req.Header.Set("Idempotency-Key", "step6-concurrent-0001")
			rec := httptest.NewRecorder()
			app.Echo().ServeHTTP(rec, req)
			results <- rec
		})
	}
	close(start)
	group.Wait()
	close(results)
	var first *httptest.ResponseRecorder
	for result := range results {
		if first == nil {
			first = result
			continue
		}
		assertSameCommandReplay(t, first, result)
	}
	if first == nil {
		t.Fatal("concurrent command returned no results")
	}
	if first.Code != http.StatusCreated {
		t.Fatalf("concurrent first result = %d %s", first.Code, first.Body.String())
	}
	groups := getToken(t, app, serverPath(app, "/groups"), token)
	if total := dataOf(t, groups)["total"]; total != float64(1) {
		t.Fatalf("concurrent group total = %v, want 1", total)
	}
}

// assertSameCommandReplay verifies that a completed mutation retains its
// original status, JSON body, and ETag while emitting zero X-Zephyr-* headers.
func assertSameCommandReplay(t *testing.T, first, replay *httptest.ResponseRecorder) {
	t.Helper()
	if first.Code < http.StatusOK || first.Code >= http.StatusMultipleChoices {
		t.Fatalf("first command = %d %s", first.Code, first.Body.String())
	}
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay = %d %s, first = %d %s", replay.Code, replay.Body.String(), first.Code, first.Body.String())
	}
	if replay.Header().Get("ETag") != first.Header().Get("ETag") {
		t.Fatalf("replay ETag = %q, want %q", replay.Header().Get("ETag"), first.Header().Get("ETag"))
	}
	for _, legacy := range []string{"X-Zephyr-Command-ID", "X-Zephyr-State-Cursor", "X-Zephyr-State-Epoch", "X-Zephyr-State-GEID", "X-Zephyr-Sync-Required"} {
		if first.Header().Get(legacy) != "" || replay.Header().Get(legacy) != "" {
			t.Fatalf("unexpected legacy header %s on response", legacy)
		}
	}
}

// registerForIdempotency creates a regular target account and returns its
// canonical decimal snowflake ID string for moderation and RBAC commands.
func registerForIdempotency(t *testing.T, app *server.App, username string) string {
	t.Helper()
	registered := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"`+username+`","password":"secret123","device_id":"dev-`+username+`"}`)
	if registered.Code != http.StatusCreated {
		t.Fatalf("register target = %d %s", registered.Code, registered.Body.String())
	}
	user, _ := dataOf(t, registered)["user"].(map[string]any)
	id, ok := user["id"].(string)
	if !ok || id == "" {
		t.Fatalf("register target ID = %v (body=%s)", user["id"], registered.Body.String())
	}
	return id
}
