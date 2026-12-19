package server_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/server"
)

// TestAccountMutationsRequireAndReplayDurably covers the account-specific
// adapters that share the same sequenced HTTP contract as channel and RBAC.
func TestAccountMutationsRequireAndReplayDurably(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	missing := httptest.NewRequest(http.MethodPost, "/api/v1/auth/local/register", strings.NewReader(`{"username":"missing","password":"secret123"}`))
	missing.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	missingRec := httptest.NewRecorder()
	app.Echo().ServeHTTP(missingRec, missing)
	if missingRec.Code != http.StatusBadRequest || decode(t, missingRec)["code"] != "request.invalid_parameters" {
		t.Fatalf("missing account key = %d %s", missingRec.Code, missingRec.Body.String())
	}

	registerBody := `{"username":"account-idem","password":"secret123","nickname":"First"}`
	registerFirst := postJSONIdempotency(t, app, "/api/v1/auth/local/register", "account-register-0001", registerBody)
	registerReplay := postJSONIdempotency(t, app, "/api/v1/auth/local/register", "account-register-0001", registerBody)
	assertSameCommandReplay(t, registerFirst, registerReplay)

	profileBody := `{"nickname":"Second"}`
	profileHeaders := http.Header{"Idempotency-Key": {"account-profile-0001"}}
	profileFirst := requestTokenWithHeaders(t, app, http.MethodPatch, "/api/v1/me", ownerToken, profileBody, profileHeaders)
	profileReplay := requestTokenWithHeaders(t, app, http.MethodPatch, "/api/v1/me", ownerToken, profileBody, profileHeaders)
	assertSameCommandReplay(t, profileFirst, profileReplay)
}

// TestStepSixMutationsRequireAndReplayDurably exercises the shared durable
// command path through channel, moderation, and RBAC control mutations.
func TestStepSixMutationsRequireAndReplayDurably(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	missing := httptest.NewRequest(http.MethodPost, "/api/v1/groups", strings.NewReader(`{"name":"Missing","position":1,"visibility":"public"}`))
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
	groupFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/groups", ownerToken, groupBody, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	groupReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/groups", ownerToken, groupBody, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	assertSameCommandReplay(t, groupFirst, groupReplay)
	groupID, ok := dataOf(t, groupFirst)["id"].(string)
	if !ok || groupID == "" {
		t.Fatalf("group response = %s", groupFirst.Body.String())
	}
	groupMismatch := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/groups", ownerToken, `{"name":"Other","position":1,"visibility":"public"}`, http.Header{"Idempotency-Key": {"step6-group-00001"}})
	if groupMismatch.Code != http.StatusConflict || decode(t, groupMismatch)["code"] != "request.idempotency_mismatch" {
		t.Fatalf("group key mismatch = %d %s", groupMismatch.Code, groupMismatch.Body.String())
	}

	memberID := registerForIdempotency(t, app, "idemmember")
	groupAccess := getToken(t, app, "/api/v1/groups/"+groupID+"/access", ownerToken)
	groupETag := groupAccess.Header().Get("ETag")
	if groupETag == "" {
		t.Fatal("group access response omitted ETag")
	}
	accessBody := `{"principal_type":"role","role_key":"member"}`
	accessHeaders := http.Header{"Idempotency-Key": {"step6-acl-group-001"}, "If-Match": {groupETag}}
	accessFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/groups/"+groupID+"/access", ownerToken, accessBody, accessHeaders)
	accessReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/groups/"+groupID+"/access", ownerToken, accessBody, accessHeaders)
	assertSameCommandReplay(t, accessFirst, accessReplay)
	if accessFirst.Header().Get("ETag") == "" {
		t.Fatal("group ACL response omitted replayable ETag")
	}

	channelBody := `{"group_id":"` + groupID + `","name":"Idempotent Voice","mode":"voice","temporary":false,"visibility":"public","capacity":8,"position":1,"pinned":false}`
	channelFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/channels", ownerToken, channelBody, http.Header{"Idempotency-Key": {"step6-channel-0001"}})
	channelID, ok := dataOf(t, channelFirst)["id"].(string)
	if !ok || channelID == "" {
		t.Fatalf("channel response = %s", channelFirst.Body.String())
	}
	channelGet := getToken(t, app, "/api/v1/channels/"+channelID, ownerToken)
	channelETag := channelGet.Header().Get("ETag")
	groupAccess = getToken(t, app, "/api/v1/groups/"+groupID+"/access", ownerToken)
	parentETag := groupAccess.Header().Get("ETag")
	channelACLBody := fmt.Sprintf(`{"principal_type":"role","role_key":"member","grant_parent":true,"parent_etag":%q}`, parentETag)
	channelACLHeaders := http.Header{"Idempotency-Key": {"step6-acl-channel001"}, "If-Match": {channelETag}}
	channelACLFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/channels/"+channelID+"/access", ownerToken, channelACLBody, channelACLHeaders)
	channelACLReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/channels/"+channelID+"/access", ownerToken, channelACLBody, channelACLHeaders)
	assertSameCommandReplay(t, channelACLFirst, channelACLReplay)
	if dataOf(t, channelACLFirst)["parent_etag"] == "" || dataOf(t, channelACLReplay)["parent_etag"] != dataOf(t, channelACLFirst)["parent_etag"] {
		t.Fatalf("channel ACL parent_etag replay = first:%v replay:%v", dataOf(t, channelACLFirst)["parent_etag"], dataOf(t, channelACLReplay)["parent_etag"])
	}

	muteBody := `{"scope":{"type":"server"},"user_id":"` + memberID + `","kind":"text","reason":"test"}`
	muteFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/mutes", ownerToken, muteBody, http.Header{"Idempotency-Key": {"step6-mute-create001"}})
	muteReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/mutes", ownerToken, muteBody, http.Header{"Idempotency-Key": {"step6-mute-create001"}})
	assertSameCommandReplay(t, muteFirst, muteReplay)

	roleBody := `{"key":"helper","display_name":"Helper","rank":10}`
	roleFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/roles", ownerToken, roleBody, http.Header{"Idempotency-Key": {"step6-role-create001"}})
	roleReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/roles", ownerToken, roleBody, http.Header{"Idempotency-Key": {"step6-role-create001"}})
	assertSameCommandReplay(t, roleFirst, roleReplay)

	bindingBody := `{"user_id":"` + memberID + `","role_key":"helper","scope":{"type":"server"}}`
	bindingFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/bindings", ownerToken, bindingBody, http.Header{"Idempotency-Key": {"step6-binding-create"}})
	bindingReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/bindings", ownerToken, bindingBody, http.Header{"Idempotency-Key": {"step6-binding-create"}})
	assertSameCommandReplay(t, bindingFirst, bindingReplay)

	config := getToken(t, app, "/api/v1/rbac/config?scope_type=server", ownerToken)
	configETag := config.Header().Get("ETag")
	resetHeaders := http.Header{"Idempotency-Key": {"step6-config-reset01"}, "If-Match": {configETag}}
	resetBody := `{"scope":{"type":"server"}}`
	resetFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/config/reset", ownerToken, resetBody, resetHeaders)
	resetReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/rbac/config/reset", ownerToken, resetBody, resetHeaders)
	assertSameCommandReplay(t, resetFirst, resetReplay)
	if resetFirst.Header().Get("ETag") == "" {
		t.Fatal("config response omitted replayable ETag")
	}

	transferBody := `{"target_user_id":"` + memberID + `"}`
	transferFirst := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/owner/transfer", ownerToken, transferBody, http.Header{"Idempotency-Key": {"step6-owner-transfer"}})
	transferReplay := requestTokenWithHeaders(t, app, http.MethodPost, "/api/v1/owner/transfer", ownerToken, transferBody, http.Header{"Idempotency-Key": {"step6-owner-transfer"}})
	assertSameCommandReplay(t, transferFirst, transferReplay)
}

// TestDurableCommandReplayRequiresSyncAfterRestart ensures an HTTP replay does
// not return a cursor from a prior process epoch.
func TestDurableCommandReplayRequiresSyncAfterRestart(t *testing.T) {
	dir := t.TempDir()
	firstApp := newAppAt(t, dir)
	_, token := activateAdmin(t, firstApp)
	body := `{"name":"Restart","position":1,"visibility":"public"}`
	headers := http.Header{"Idempotency-Key": {"step6-restart-group"}}
	first := requestTokenWithHeaders(t, firstApp, http.MethodPost, "/api/v1/groups", token, body, headers)
	if first.Code != http.StatusCreated {
		t.Fatalf("first command = %d %s", first.Code, first.Body.String())
	}
	if err := firstApp.Close(); err != nil {
		t.Fatal(err)
	}

	secondApp := newAppAt(t, dir)
	replay := requestTokenWithHeaders(t, secondApp, http.MethodPost, "/api/v1/groups", token, body, headers)
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() || replay.Header().Get("X-Zephyr-Command-ID") != first.Header().Get("X-Zephyr-Command-ID") {
		t.Fatalf("restart replay = %d %s headers=%v", replay.Code, replay.Body.String(), replay.Header())
	}
	if replay.Header().Get("X-Zephyr-Sync-Required") != "true" || replay.Header().Get("X-Zephyr-State-Cursor") != "" || replay.Header().Get("X-Zephyr-State-Epoch") != "" || replay.Header().Get("X-Zephyr-State-GEID") != "" {
		t.Fatalf("restart replay checkpoint headers = %v", replay.Header())
	}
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
			req := httptest.NewRequest(http.MethodPost, "/api/v1/groups", strings.NewReader(body))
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
	groups := getToken(t, app, "/api/v1/groups", token)
	if total := dataOf(t, groups)["total"]; total != float64(1) {
		t.Fatalf("concurrent group total = %v, want 1", total)
	}
}

// assertSameCommandReplay verifies that a completed same-epoch mutation retains
// its original envelope, command identity, resource headers, and checkpoint.
func assertSameCommandReplay(t *testing.T, first, replay *httptest.ResponseRecorder) {
	t.Helper()
	if first.Code < http.StatusOK || first.Code >= http.StatusMultipleChoices {
		t.Fatalf("first command = %d %s", first.Code, first.Body.String())
	}
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay = %d %s, first = %d %s", replay.Code, replay.Body.String(), first.Code, first.Body.String())
	}
	for _, header := range []string{"X-Zephyr-Command-ID", "X-Zephyr-State-Cursor", "X-Zephyr-State-Epoch", "X-Zephyr-State-GEID", "ETag"} {
		if replay.Header().Get(header) != first.Header().Get(header) {
			t.Fatalf("replay %s = %q, want %q", header, replay.Header().Get(header), first.Header().Get(header))
		}
	}
}

// registerForIdempotency creates a regular target account and returns its
// canonical decimal snowflake ID string for moderation and RBAC commands.
func registerForIdempotency(t *testing.T, app *server.App, username string) string {
	t.Helper()
	registered := postJSON(t, app, "/api/v1/auth/local/register", `{"username":"`+username+`","password":"secret123"}`)
	if registered.Code != http.StatusCreated {
		t.Fatalf("register target = %d %s", registered.Code, registered.Body.String())
	}
	user := dataOf(t, registered)
	id, ok := user["id"].(string)
	if !ok || id == "" {
		t.Fatalf("register target ID = %v (body=%s)", user["id"], registered.Body.String())
	}
	return id
}
