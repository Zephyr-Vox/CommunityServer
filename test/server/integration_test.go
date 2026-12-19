package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/server"
)

var testCommandKeyCounter atomic.Int64

func postJSON(t *testing.T, app *server.App, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if path == "/api/v2/auth/local/register" {
		req.Header.Set("Idempotency-Key", fmt.Sprintf("test-register-%016d", testCommandKeyCounter.Add(1)))
	}
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	return rec
}

func postJSONIdempotency(t *testing.T, app *server.App, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("Idempotency-Key", key)
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	return rec
}

func postJSONToken(t *testing.T, app *server.App, path, token, body string) *httptest.ResponseRecorder {
	return requestToken(t, app, http.MethodPost, path, token, body)
}

func requestToken(t *testing.T, app *server.App, method, path, token, body string) *httptest.ResponseRecorder {
	return requestTokenWithHeaders(t, app, method, path, token, body, nil)
}

// requestTokenWithHeaders issues one authenticated JSON request with the exact
// caller-supplied concurrency headers needed by resource mutation tests.
func requestTokenWithHeaders(t *testing.T, app *server.App, method, path, token, body string, headers http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	for key, values := range headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		if len(req.Header.Values("Idempotency-Key")) == 0 {
			req.Header.Set("Idempotency-Key", fmt.Sprintf("test-command-%016d", testCommandKeyCounter.Add(1)))
		}
	}
	if token != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	return rec
}

func getToken(t *testing.T, app *server.App, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return resp
}

func dataOf(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	resp := decode(t, rec)
	if resp["code"] != "ok" {
		t.Fatalf("envelope = %+v, want success", resp)
	}
	data, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("data missing: %v", resp)
	}
	return data
}

func activateAdmin(t *testing.T, app *server.App) (code, token string) {
	t.Helper()
	var ok bool
	code, ok, err := app.EnsureActivationCode(context.Background())
	if err != nil || !ok {
		t.Fatalf("EnsureActivationCode = (_, %v, %v)", ok, err)
	}
	rec := postJSONIdempotency(t, app, "/api/v2/admin/activate/local", "activate-owner-0001",
		`{"code":"`+code+`","username":"boss","password":"secret123","device_id":"dev-admin"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate status = %d, body = %s", rec.Code, rec.Body.String())
	}
	token, _ = dataOf(t, rec)["access_token"].(string)
	if token == "" {
		t.Fatalf("1-RTT activate omitted access_token: %s", rec.Body.String())
	}
	return code, token
}

func TestBootstrapActivateLoginMe(t *testing.T) {
	app := newTestApp(t)

	rec := get(t, app, "/api/v2/metadata")
	authMeta, _ := dataOf(t, rec)["auth"].(map[string]any)
	if authMeta["activation_required"] != true {
		t.Fatalf("metadata auth = %v, want activation required", authMeta)
	}

	_, token := activateAdmin(t, app)

	rec = get(t, app, "/api/v2/metadata")
	authMeta, _ = dataOf(t, rec)["auth"].(map[string]any)
	if authMeta["activation_required"] != false {
		t.Fatalf("metadata auth = %v, want activation done", authMeta)
	}

	// Gateway account profile.
	rec = getToken(t, app, "/api/v2/me", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("me status = %d, body = %s", rec.Code, rec.Body.String())
	}
	me := dataOf(t, rec)
	if me["username"] != "boss" || me["auth_source"] != "local" {
		t.Fatalf("me = %v, want local boss account", me)
	}

	// Gateway server directory.
	rec = getToken(t, app, "/api/v2/servers", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("servers status = %d, body = %s", rec.Code, rec.Body.String())
	}
	serversPage := dataOf(t, rec)
	items, _ := serversPage["items"].([]any)
	if len(items) != 1 || serversPage["total"] != float64(1) {
		t.Fatalf("servers = %+v, want 1 community server", serversPage)
	}
	srvSummary, _ := items[0].(map[string]any)
	if srvSummary["id"] != app.ServerID() {
		t.Fatalf("server summary id = %v, want %s", srvSummary["id"], app.ServerID())
	}

	// Server-scoped self authority.
	rec = getToken(t, app, serverPath(app, "/me"), token)
	if rec.Code != http.StatusOK {
		t.Fatalf("server me status = %d, body = %s", rec.Code, rec.Body.String())
	}
	memberSelf := dataOf(t, rec)
	perms, ok := memberSelf["server_permissions"].([]any)
	if !ok {
		t.Fatalf("server_permissions missing: %v", memberSelf)
	}
	has := func(want string) bool {
		for _, p := range perms {
			if p == want {
				return true
			}
		}
		return false
	}
	if !has("*") {
		t.Fatalf("owner server_permissions = %v, want wildcard", perms)
	}

	// Wrong :server_id must return 404 server.not_found.
	wrongSrv := getToken(t, app, "/api/v2/servers/nonexistent_server/me", token)
	if wrongSrv.Code != http.StatusNotFound || decode(t, wrongSrv)["code"] != "server.not_found" {
		t.Fatalf("wrong server_id = %d %s, want 404 server.not_found", wrongSrv.Code, wrongSrv.Body.String())
	}
}

func TestRoleBindingsAndOwnerTransfer(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	register := func(username string) (string, string) {
		t.Helper()
		rec := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"`+username+`","password":"secret123","device_id":"`+username+`-device"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s status = %d, body = %s", username, rec.Code, rec.Body.String())
		}
		loginData := dataOf(t, rec)
		token, _ := loginData["access_token"].(string)
		user, _ := loginData["user"].(map[string]any)
		id, ok := user["id"].(string)
		if !ok || id == "" || token == "" {
			t.Fatalf("register %s loginData = %+v (body=%s)", username, loginData, rec.Body.String())
		}
		return id, token
	}

	aliceID, aliceToken := register("alice")
	bobID, bobToken := register("bob")

	ownerBinding := `{"user_id":"` + aliceID + `","role_key":"owner","scope":{"kind":"server"}}`
	rec := postJSONToken(t, app, serverPath(app, "/rbac/bindings"), ownerToken, ownerBinding)
	if rec.Code != http.StatusConflict || decode(t, rec)["code"] != "rbac.last_owner_protected" {
		t.Fatalf("generic owner binding status = %d, body = %s", rec.Code, rec.Body.String())
	}

	adminBinding := `{"user_id":"` + aliceID + `","role_key":"admin","scope":{"kind":"server"}}`
	rec = postJSONToken(t, app, serverPath(app, "/rbac/bindings"), ownerToken, adminBinding)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin binding status = %d, body = %s", rec.Code, rec.Body.String())
	}
	bobAdminBinding := `{"user_id":"` + bobID + `","role_key":"admin","scope":{"kind":"server"}}`
	rec = postJSONToken(t, app, serverPath(app, "/rbac/bindings"), ownerToken, bobAdminBinding)
	if rec.Code != http.StatusCreated {
		t.Fatalf("second admin binding status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec = getToken(t, app, serverPath(app, "/rbac/bindings"), aliceToken); rec.Code != http.StatusOK {
		t.Fatalf("promoted admin bindings status = %d, body = %s", rec.Code, rec.Body.String())
	}

	transfer := `{"target_user_id":"` + aliceID + `"}`
	rec = postJSONToken(t, app, serverPath(app, "/owner/transfer"), ownerToken, transfer)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner transfer status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for name, request := range map[string]func() *httptest.ResponseRecorder{
		"kick": func() *httptest.ResponseRecorder {
			return postJSONToken(t, app, serverPath(app, "/users/"+aliceID+"/kick"), bobToken, "")
		},
		"ban": func() *httptest.ResponseRecorder {
			return postJSONToken(t, app, serverPath(app, "/users/"+aliceID+"/ban"), bobToken, "")
		},
		"delete": func() *httptest.ResponseRecorder {
			return requestToken(t, app, http.MethodDelete, serverPath(app, "/users/"+aliceID), bobToken, "")
		},
	} {
		if rec := request(); rec.Code != http.StatusForbidden {
			t.Fatalf("%s new owner status = %d, want 403, body = %s", name, rec.Code, rec.Body.String())
		}
	}

	role := `{"key":"moderator","display_name":"Moderator","rank":500}`
	rec = postJSONToken(t, app, serverPath(app, "/rbac/roles"), ownerToken, role)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("previous owner role create status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
	rec = postJSONToken(t, app, serverPath(app, "/rbac/roles"), aliceToken, role)
	if rec.Code != http.StatusCreated {
		t.Fatalf("new owner role create status = %d, body = %s", rec.Code, rec.Body.String())
	}
	roleETag := rec.Header().Get("ETag")
	if roleETag == "" {
		t.Fatalf("role create omitted ETag: %s", rec.Body.String())
	}
	permissionConfig := `{"scope":{"kind":"server"},"config":{"owner":["*"],"admin":[],"member":[],"moderator":["invite.manage"]}}`
	configRead := getToken(t, app, serverPath(app, "/rbac/config?scope_kind=server"), aliceToken)
	if configRead.Code != http.StatusOK || configRead.Header().Get("ETag") == "" {
		t.Fatalf("permission config read = %d, etag=%q, body=%s", configRead.Code, configRead.Header().Get("ETag"), configRead.Body.String())
	}
	rec = requestTokenWithHeaders(t, app, http.MethodPut, serverPath(app, "/rbac/config"), aliceToken, permissionConfig, http.Header{"If-Match": {configRead.Header().Get("ETag")}})
	if rec.Code != http.StatusOK {
		t.Fatalf("permission config update status = %d, body = %s", rec.Code, rec.Body.String())
	}
	configETag := rec.Header().Get("ETag")
	if configETag == "" {
		t.Fatal("permission config update omitted ETag")
	}
	moderatorBinding := `{"user_id":"` + bobID + `","role_key":"moderator","scope":{"kind":"server"}}`
	rec = postJSONToken(t, app, serverPath(app, "/rbac/bindings"), aliceToken, moderatorBinding)
	if rec.Code != http.StatusCreated {
		t.Fatalf("new owner binding status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var bindingResp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bindingResp); err != nil || bindingResp.Data.ID == "" {
		t.Fatalf("moderator binding ID decode failed: err=%v, body=%s", err, rec.Body.String())
	}
	bindingID := bindingResp.Data.ID
	rec = postJSONToken(t, app, serverPath(app, "/invites"), bobToken, `{}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("custom role permission status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = requestTokenWithHeaders(t, app, http.MethodPatch, serverPath(app, "/rbac/roles/moderator"), aliceToken,
		`{"display_name":"Moderation","rank":400}`, http.Header{"If-Match": {roleETag}})
	if rec.Code != http.StatusOK {
		t.Fatalf("role patch status = %d, body = %s", rec.Code, rec.Body.String())
	}
	roleETag = rec.Header().Get("ETag")
	rec = requestTokenWithHeaders(t, app, http.MethodPost, serverPath(app, "/rbac/config/reset"), aliceToken, `{"scope":{"kind":"server"}}`, http.Header{"If-Match": {configETag}})
	if rec.Code != http.StatusOK {
		t.Fatalf("permission config reset status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = requestTokenWithHeaders(t, app, http.MethodDelete, serverPath(app, "/rbac/roles/moderator"), aliceToken, "", http.Header{"If-Match": {roleETag}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("referenced role delete status = %d, want 409, body = %s", rec.Code, rec.Body.String())
	}
	rec = requestToken(t, app, http.MethodDelete, serverPath(app, "/rbac/bindings/"+bindingID), aliceToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("binding delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = requestTokenWithHeaders(t, app, http.MethodDelete, serverPath(app, "/rbac/roles/moderator"), aliceToken, "", http.Header{"If-Match": {roleETag}})
	if rec.Code != http.StatusNoContent {
		t.Fatalf("role delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestUserManagementFlow(t *testing.T) {
	app := newTestApp(t)
	_, adminToken := activateAdmin(t, app)

	rec := postJSON(t, app, "/api/v2/auth/local/register",
		`{"username":"alice","password":"secret123","device_id":"dev-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, body = %s", rec.Code, rec.Body.String())
	}
	aliceToken, _ := dataOf(t, rec)["access_token"].(string)

	rec = getToken(t, app, serverPath(app, "/users"), adminToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("list users status = %d", rec.Code)
	}
	var list struct {
		Data struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data.Items) != 2 || list.Data.Total != 2 {
		t.Fatalf("users = %d (total=%d), want boss + alice", len(list.Data.Items), list.Data.Total)
	}

	var aliceID string
	for _, u := range list.Data.Items {
		if u["username"] == "alice" {
			aliceID, _ = u["id"].(string)
		}
	}
	if aliceID == "" {
		t.Fatal("alice missing from user list")
	}

	// Kick: alice's existing access token dies immediately.
	rec = postJSONToken(t, app, serverPath(app, "/users/"+aliceID+"/kick"), adminToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("kick status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec = getToken(t, app, "/api/v2/me", aliceToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("kicked token status = %d, want 401", rec.Code)
	}

	// Ban: login is rejected while banned.
	rec = postJSONToken(t, app, serverPath(app, "/users/"+aliceID+"/ban"), adminToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("ban status = %d", rec.Code)
	}
	rec = postJSON(t, app, "/api/v2/auth/local/login",
		`{"username":"alice","password":"secret123","device_id":"dev-1"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("banned login status = %d, want 403", rec.Code)
	}

	// Unban: login works again.
	rec = postJSONToken(t, app, serverPath(app, "/users/"+aliceID+"/unban"), adminToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("unban status = %d", rec.Code)
	}
	rec = postJSON(t, app, "/api/v2/auth/local/login",
		`{"username":"alice","password":"secret123","device_id":"dev-1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("unbanned login status = %d, want 200", rec.Code)
	}

	// Delete: user is gone and later lookups 404.
	rec = requestToken(t, app, http.MethodDelete, serverPath(app, "/users/"+aliceID), adminToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = getToken(t, app, serverPath(app, "/users/"+aliceID), adminToken)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted user status = %d, want 404", rec.Code)
	}
}

func TestInviteLifecycle(t *testing.T) {
	app := newTestAppWithMode(t, "invite_only")
	_, adminToken := activateAdmin(t, app)

	// Missing invite returns 400 auth.invite_required.
	missing := postJSON(t, app, "/api/v2/auth/local/register",
		`{"username":"alice","password":"secret123","device_id":"dev-1"}`)
	if missing.Code != http.StatusBadRequest || decode(t, missing)["code"] != "auth.invite_required" {
		t.Fatalf("missing invite = %d %s, want 400 auth.invite_required", missing.Code, missing.Body.String())
	}

	rec := postJSONToken(t, app, serverPath(app, "/invites"), adminToken, `{}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invite status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := dataOf(t, rec)
	code, _ := data["code"].(string)
	if code == "" {
		t.Fatal("plaintext invite code missing")
	}

	rec = postJSON(t, app, "/api/v2/auth/local/register",
		`{"username":"alice","password":"secret123","invite":"`+code+`","device_id":"dev-1"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite register status = %d, body = %s", rec.Code, rec.Body.String())
	}
	memberToken, _ := dataOf(t, rec)["access_token"].(string)

	rec = getToken(t, app, serverPath(app, "/invites"), adminToken)
	if rec.Code != http.StatusOK {
		t.Fatalf("list invites status = %d", rec.Code)
	}
	var list struct {
		Data struct {
			Items []map[string]any `json:"items"`
			Total int              `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Data.Items) != 1 || list.Data.Total != 1 {
		t.Fatalf("invites = %d (total=%d), want 1", len(list.Data.Items), list.Data.Total)
	}
	inviteID, _ := list.Data.Items[0]["id"].(string)
	if inviteID == "" {
		t.Fatalf("invite ID missing: %v", list.Data.Items[0])
	}

	// Members must not manage invites.
	rec = getToken(t, app, serverPath(app, "/invites"), memberToken)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("member list invites status = %d, want 403", rec.Code)
	}

	// Deleting the invite makes the code unredeemable.
	rec = requestToken(t, app, http.MethodDelete, serverPath(app, "/invites/"+inviteID), adminToken, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete invite status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = postJSON(t, app, "/api/v2/auth/local/register",
		`{"username":"bob","password":"secret123","invite":"`+code+`","device_id":"dev-2"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("redeem deleted invite status = %d, want 400", rec.Code)
	}
}

func TestEnvelopeContract(t *testing.T) {
	app := newTestApp(t)

	// Validation failures render as request.invalid_parameters with details.fields.
	rec := postJSON(t, app, "/api/v2/auth/local/register",
		`{"username":"x","password":"secret","device_id":"dev-1"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("weak register status = %d", rec.Code)
	}
	resp := decode(t, rec)
	if resp["code"] != "request.invalid_parameters" {
		t.Fatalf("code = %v, want request.invalid_parameters", resp["code"])
	}
	if _, hasData := resp["data"]; hasData {
		t.Fatalf("error envelope must omit data: %+v", resp)
	}
	details, ok := resp["details"].(map[string]any)
	if !ok {
		t.Fatalf("details missing: %+v", resp)
	}
	fields, ok := details["fields"].(map[string]any)
	if !ok || fields["username"] == nil || fields["password"] == nil {
		t.Fatalf("details.fields = %v, want username+password", details)
	}

	// Unauthenticated requests render as auth.unauthorized.
	rec = get(t, app, "/api/v2/me")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("me status = %d, want 401", rec.Code)
	}
	if resp := decode(t, rec); resp["code"] != "auth.unauthorized" {
		t.Fatalf("code = %v, want auth.unauthorized", resp["code"])
	}
}

func TestRateLimitEnvelope(t *testing.T) {
	app := newTestAppWith(t, t.TempDir(), "open", 1)

	for i := range 5 {
		res := postJSON(t, app, "/api/v2/auth/local/login",
			`{"username":"nobody","password":"wrong123","device_id":"dev-1"}`)
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("login %d status = %d, want 401", i+1, res.Code)
		}
	}
	limited := postJSON(t, app, "/api/v2/auth/local/login",
		`{"username":"nobody","password":"wrong123","device_id":"dev-1"}`)
	if limited.Code != http.StatusTooManyRequests {
		t.Fatalf("6th login status = %d, want 429", limited.Code)
	}
	if resp := decode(t, limited); resp["code"] != "server.rate_limited" || resp["retryable"] != true {
		t.Fatalf("envelope = %+v, want retryable server.rate_limited", resp)
	}
	if limited.Header().Get("Retry-After") == "" {
		t.Fatal("429 response missing Retry-After header")
	}
}

func TestPublicRateLimitsAreEndpointIsolated(t *testing.T) {
	app := newTestAppWith(t, t.TempDir(), "open", 1)

	for range 5 {
		_ = postJSON(t, app, "/api/v2/auth/local/login", `{"username":"nobody","password":"wrong123","device_id":"dev-1"}`)
	}
	if rec := postJSON(t, app, "/api/v2/auth/local/login", `{"username":"nobody","password":"wrong123","device_id":"dev-1"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login status = %d, want 429", rec.Code)
	}

	if rec := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"alice","password":"secret123","device_id":"dev-a"}`); rec.Code != http.StatusCreated {
		t.Fatalf("register consumed login budget: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	for i := range 4 {
		_ = postJSON(t, app, "/api/v2/auth/local/register", fmt.Sprintf(`{"username":"user%d","password":"secret123","device_id":"dev-%d"}`, i, i))
	}
	if rec := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"bob","password":"secret123","device_id":"dev-b"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th register status = %d, want 429", rec.Code)
	} else if resp := decode(t, rec); resp["code"] != "server.rate_limited" {
		t.Fatalf("6th register code = %v, want server.rate_limited", resp["code"])
	}

	for i := range 5 {
		if rec := postJSON(t, app, "/api/v2/admin/activate/local", `{"code":"wrong","username":"boss","password":"secret123","device_id":"dev-boss"}`); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("activate %d consumed login or register budget", i+1)
		}
	}
	if rec := postJSON(t, app, "/api/v2/admin/activate/local", `{"code":"wrong","username":"boss","password":"secret123","device_id":"dev-boss"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th activate status = %d, want 429", rec.Code)
	} else if resp := decode(t, rec); resp["code"] != "server.rate_limited" {
		t.Fatalf("6th activate code = %v, want server.rate_limited", resp["code"])
	}
}

func TestInviteRegistrationIsRateLimited(t *testing.T) {
	app := newTestAppWith(t, t.TempDir(), "invite_only", 1)
	request := `{"username":"alice","password":"secret123","invite":"invalid","device_id":"dev-1"}`
	for i := range 5 {
		if rec := postJSON(t, app, "/api/v2/auth/local/register", request); rec.Code == http.StatusTooManyRequests {
			t.Fatalf("invite registration %d unexpectedly limited: %s", i+1, rec.Body.String())
		}
	}
	if rec := postJSON(t, app, "/api/v2/auth/local/register", request); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("6th invite registration status = %d, want 429", rec.Code)
	} else if resp := decode(t, rec); resp["code"] != "server.rate_limited" {
		t.Fatalf("6th invite registration code = %v, want server.rate_limited", resp["code"])
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}
