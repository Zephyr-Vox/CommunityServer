package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/validation"
)

func loginToken(t *testing.T, e *env, username, password string) string {
	t.Helper()
	result, err := e.svc.Login(context.Background(), username, password, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	return result.AccessToken
}

func requestMethodWithToken(t *testing.T, app *echo.Echo, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		req.Header.Set("Idempotency-Key", "auth-test-command-0001")
	}
	if token != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func newUserService(t *testing.T, e *env) *auth.UserService {
	t.Helper()
	return auth.NewUserService(e.stores, e.principals, nil)
}

func newAuthedEcho(t *testing.T, e *env) (*echo.Echo, *rbac.Authorizer) {
	t.Helper()
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.Use(newJWTMiddleware(e.secret, e.serverID))
	app.Use(rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)))
	return app, rbac.NewAuthorizer(e.stores.Roles)
}

func TestFirstOwnerActivation(t *testing.T) {
	e := newEnv(t)
	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, pending, err := mgr.EnsureCode(context.Background())
	if err != nil || !pending || len(code) != 16 {
		t.Fatalf("EnsureCode = (%q, %v, %v)", code, pending, err)
	}
	activation, err := mgr.Activate(context.Background(), "activation-owner-0001", code, "boss", "secret123", "", "dev-owner-1")
	if err != nil {
		t.Fatal(err)
	}
	owner := activation.User
	bindings, err := e.stores.Roles.ListBindings(context.Background(), owner.ID)
	if err != nil || len(bindings) != 1 || bindings[0].RoleKey != "owner" || bindings[0].ScopeType != "server" {
		t.Fatalf("owner bindings = %v, err = %v", bindings, err)
	}
	state, err := e.stores.Installation.Get(context.Background())
	if err != nil || state.Initialized != 1 {
		t.Fatalf("installation = %+v, err = %v", state, err)
	}
	if _, pending, err := mgr.EnsureCode(context.Background()); err != nil || pending {
		t.Fatalf("EnsureCode after activation = (_, %v, %v)", pending, err)
	}
}

func TestFirstOwnerActivationReplayWithoutRuntime(t *testing.T) {
	e := newEnv(t)
	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := mgr.EnsureCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	first, err := mgr.Activate(context.Background(), "activation-replay-0001", code, "boss", "secret123", "", "dev-owner-1")
	if err != nil {
		t.Fatal(err)
	}
	replay, err := mgr.Activate(context.Background(), "activation-replay-0001", code, "boss", "secret123", "", "dev-owner-1")
	if err != nil {
		t.Fatal(err)
	}
	if !replay.Replayed || replay.CommandID != first.CommandID || replay.User.ID != first.User.ID {
		t.Fatalf("activation replay = %+v, first = %+v", replay, first)
	}
}

func TestFirstOwnerActivationConcurrent(t *testing.T) {
	e := newEnv(t)
	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := mgr.EnsureCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := 0
	for i := 0; i < 8; i++ {
		wg.Go(func() {
			if _, err := mgr.Activate(context.Background(), "activation-concurrent-"+strconv.Itoa(i), code, "boss"+strconv.Itoa(i), "secret123", "", "dev-"+strconv.Itoa(i)); err == nil {
				mu.Lock()
				successes++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if successes != 1 {
		t.Fatalf("successful activations = %d, want 1", successes)
	}
	if owners, err := e.stores.Installation.CountOwners(context.Background()); err != nil || owners != 1 {
		t.Fatalf("owners = %d, err = %v", owners, err)
	}
}

func TestRegisterWritesMemberBinding(t *testing.T) {
	e := newEnv(t)
	svc := auth.NewRegisterService(e.stores, auth.RegistrationOpen)
	user, err := svc.Register(context.Background(), "alice", "secret123", "", "")
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := e.stores.Roles.ListBindings(context.Background(), user.ID)
	if err != nil || len(bindings) != 1 || bindings[0].RoleKey != "member" {
		t.Fatalf("bindings = %v, err = %v", bindings, err)
	}
}

func TestInviteCannotGrantOwner(t *testing.T) {
	e := newEnv(t)
	svc := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	admin := e.createUser(t, "admin", "secret123", "admin")
	if _, _, err := svc.Create(context.Background(), admin.ID, "owner", 1, nil); !errors.Is(err, auth.ErrUnknownRole) {
		t.Fatalf("Create owner invite = %v, want ErrUnknownRole", err)
	}
}

func TestDBAuthorizerUsesServerBindings(t *testing.T) {
	e := newEnv(t)
	admin := e.createUser(t, "admin", "secret123", "admin")
	member := e.createUser(t, "member", "secret123", "member")
	authz := rbac.NewAuthorizer(e.stores.Roles)
	adminPrincipal := rbac.Principal{UserID: admin.ID, Bindings: []rbac.RoleBinding{{RoleKey: "admin", ScopeType: "server"}}}
	memberPrincipal := rbac.Principal{UserID: member.ID, Bindings: []rbac.RoleBinding{{RoleKey: "member", ScopeType: "server"}}}
	if !authz.Check(context.Background(), adminPrincipal, rbac.PermInviteManage).Allow {
		t.Fatal("admin should manage invites")
	}
	if authz.Check(context.Background(), memberPrincipal, rbac.PermInviteManage).Allow {
		t.Fatal("member must not manage invites")
	}
}

func TestOwnerCannotBeBannedOrDeleted(t *testing.T) {
	e := newEnv(t)
	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := mgr.EnsureCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	activation, err := mgr.Activate(context.Background(), "activation-owner-0002", code, "boss", "secret123", "", "dev-owner-2")
	if err != nil {
		t.Fatal(err)
	}
	owner := activation.User
	actor := e.createUser(t, "admin", "secret123", "admin")
	svc := newUserService(t, e)
	if err := svc.Ban(context.Background(), actor.ID, owner.ID); !errors.Is(err, auth.ErrOwnerProtected) {
		t.Fatalf("Ban owner = %v, want ErrOwnerProtected", err)
	}
	if err := svc.Delete(context.Background(), actor.ID, owner.ID); !errors.Is(err, auth.ErrOwnerProtected) {
		t.Fatalf("Delete owner = %v, want ErrOwnerProtected", err)
	}
	if err := e.svc.ResetPassword(context.Background(), actor.ID, owner.ID, "newsecret"); !errors.Is(err, auth.ErrOwnerProtected) {
		t.Fatalf("ResetPassword owner = %v, want ErrOwnerProtected", err)
	}
}

func TestAdminPasswordResetRejectsOwner(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	activate, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := activate.EnsureCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := activate.Activate(ctx, "activation-owner-0003", code, "boss", "secret123", "", "dev-owner-3")
	if err != nil {
		t.Fatal(err)
	}
	owner := activation.User
	admin := e.createUser(t, "admin", "secret123", "admin")
	app, authz := newAuthedEcho(t, e)
	app.POST("/api/v2/servers/:server_id/users/:id/password", auth.ResetUserPasswordHandler(e.svc), rbacecho.Require(authz, rbac.PermUserUpdate))

	path := "/api/v2/servers/" + e.serverID + "/users/" + strconv.FormatInt(owner.ID, 10) + "/password"
	rec := requestMethodWithToken(t, app, http.MethodPost, path, loginToken(t, e, admin.Username, "secret123"), `{"new_password":"Newsecret1"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("owner reset status = %d %s, want 403", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeProtectedTarget || errEnv["retryable"] != false {
		t.Fatalf("owner reset error envelope = %+v, want %s", errEnv, api.CodeProtectedTarget)
	}
}

func TestManagedProfileEmptyPatchRejected(t *testing.T) {
	e := newEnv(t)
	admin := e.createUser(t, "admin", "secret123", "admin")
	target := e.createUser(t, "target", "secret123", "member")
	users := newUserService(t, e)
	app, authz := newAuthedEcho(t, e)
	app.PATCH("/api/v2/servers/:server_id/users/:id", auth.UpdateUserHandler(users), rbacecho.Require(authz, rbac.PermUserUpdate))

	path := "/api/v2/servers/" + e.serverID + "/users/" + strconv.FormatInt(target.ID, 10)
	rec := requestMethodWithToken(t, app, http.MethodPatch, path, loginToken(t, e, admin.Username, "secret123"), `{}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty managed profile patch = %d %s, want 400", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeInvalidParameters {
		t.Fatalf("error code = %v, want %s", errEnv["code"], api.CodeInvalidParameters)
	}
	details, _ := errEnv["details"].(map[string]any)
	fields, _ := details["fields"].(map[string]any)
	if fields["nickname"] == "" {
		t.Fatalf("expected details.fields.nickname in %+v", errEnv)
	}
}

func TestManagedAuthMutationsRecheckPermissionsAfterOwnerTransfer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	activate, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := activate.EnsureCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	activation, err := activate.Activate(ctx, "activation-owner-0004", code, "oldowner", "secret123", "", "dev-owner-4")
	if err != nil {
		t.Fatal(err)
	}
	oldOwner := activation.User
	newOwner := e.createUser(t, "newowner", "secret123", "member")
	if err := e.stores.TransferOwner(ctx, oldOwner.ID, newOwner.ID); err != nil {
		t.Fatal(err)
	}
	users := newUserService(t, e)

	profileTarget := e.createUser(t, "profiletarget", "secret123", "member")
	if _, err := users.UpdateManagedProfile(ctx, oldOwner.ID, profileTarget.ID, "Changed"); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner UpdateManagedProfile = %v, want ErrPermissionRequired", err)
	}
	passwordTarget := e.createUser(t, "passwordtarget", "secret123", "member")
	if err := e.svc.ResetPassword(ctx, oldOwner.ID, passwordTarget.ID, "newsecret"); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner ResetPassword = %v, want ErrPermissionRequired", err)
	}
	kickTarget := e.createUser(t, "kicktarget", "secret123", "member")
	if err := users.Kick(ctx, oldOwner.ID, kickTarget.ID); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Kick = %v, want ErrPermissionRequired", err)
	}
	banTarget := e.createUser(t, "bantarget", "secret123", "member")
	if err := users.Ban(ctx, oldOwner.ID, banTarget.ID); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Ban = %v, want ErrPermissionRequired", err)
	}
	unbanTarget := e.createUser(t, "unbantarget", "secret123", "member")
	if err := e.stores.Users.Ban(ctx, unbanTarget.ID); err != nil {
		t.Fatal(err)
	}
	if err := users.Unban(ctx, oldOwner.ID, unbanTarget.ID); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Unban = %v, want ErrPermissionRequired", err)
	}
	deleteTarget := e.createUser(t, "deletetarget", "secret123", "member")
	if err := users.Delete(ctx, oldOwner.ID, deleteTarget.ID); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Delete = %v, want ErrPermissionRequired", err)
	}
	invites := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	if _, _, err := invites.Create(ctx, oldOwner.ID, "member", 1, nil); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Create invite = %v, want ErrPermissionRequired", err)
	}
	invite, err := e.stores.Invites.Create(ctx, sha256Hex("invite-code"), "member", 1, nil, &newOwner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := invites.Delete(ctx, oldOwner.ID, invite.ID); !errors.Is(err, auth.ErrPermissionRequired) {
		t.Fatalf("former owner Delete invite = %v, want ErrPermissionRequired", err)
	}
}

func TestMeAndInviteHandlersUseDBPermissionsAndRelativeDuration(t *testing.T) {
	e := newEnv(t)
	admin := e.createUser(t, "boss", "secret123", "admin")
	app, authz := newAuthedEcho(t, e)
	inviteSvc := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	app.GET("/api/v2/me", auth.MeHandler(e.stores.Users))
	app.POST("/api/v2/servers/:server_id/invites", auth.InviteCreateHandler(inviteSvc), rbacecho.Require(authz, rbac.PermInviteManage))
	token := loginToken(t, e, admin.Username, "secret123")

	rec := requestMethodWithToken(t, app, http.MethodGet, "/api/v2/me", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("me status = %d, body = %s", rec.Code, rec.Body.String())
	}
	meData := decodeEnvelopeData(t, rec)
	if meData["id"] != strconv.FormatInt(admin.ID, 10) || meData["username"] != "boss" || meData["auth_source"] != "local" {
		t.Fatalf("me data = %+v", meData)
	}
	if _, hasAvatarHash := meData["avatar_hash"]; !hasAvatarHash {
		t.Fatalf("me data missing avatar_hash field: %+v", meData)
	}

	// Default invite creation (max_uses=1, duration=DefaultInviteTTL).
	now := e.clock.get()
	invitesPath := "/api/v2/servers/" + e.serverID + "/invites"
	rec = requestMethodWithToken(t, app, http.MethodPost, invitesPath, token, `{}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("default invite status = %d, body = %s", rec.Code, rec.Body.String())
	}
	invData := decodeEnvelopeData(t, rec)
	inv, ok := invData["invite"].(map[string]any)
	if !ok {
		t.Fatalf("invite missing from response: %+v", invData)
	}
	if inv["max_uses"] != float64(1) || inv["uses_left"] != float64(1) || inv["role_key"] != "member" {
		t.Fatalf("default invite = %+v", inv)
	}
	if inv["expires_at"] != float64(now+auth.DefaultInviteTTL.Milliseconds()) {
		t.Fatalf("default expires_at = %v, want %d", inv["expires_at"], now+auth.DefaultInviteTTL.Milliseconds())
	}

	// Explicit max_uses and relative duration_ms.
	durationMS := (2 * time.Hour).Milliseconds()
	rec = requestMethodWithToken(t, app, http.MethodPost, invitesPath, token,
		`{"role_key":"member","max_uses":5,"duration_ms":`+strconv.FormatInt(durationMS, 10)+`}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("custom invite status = %d, body = %s", rec.Code, rec.Body.String())
	}
	customData := decodeEnvelopeData(t, rec)
	customInv, _ := customData["invite"].(map[string]any)
	if customInv["max_uses"] != float64(5) || customInv["uses_left"] != float64(5) {
		t.Fatalf("custom invite max_uses/uses_left = %+v", customInv)
	}
	if customInv["expires_at"] != float64(now+durationMS) {
		t.Fatalf("custom expires_at = %v, want %d", customInv["expires_at"], now+durationMS)
	}

	// Non-positive duration_ms returns 400 request.invalid_parameters naming duration_ms.
	badDur := requestMethodWithToken(t, app, http.MethodPost, invitesPath, token, `{"duration_ms":0}`)
	if badDur.Code != http.StatusBadRequest {
		t.Fatalf("bad duration_ms status = %d, want 400", badDur.Code)
	}
	badDurErr := decodeErrorEnvelope(t, badDur)
	if badDurErr["code"] != api.CodeInvalidParameters {
		t.Fatalf("bad duration_ms error = %+v", badDurErr)
	}
	details, _ := badDurErr["details"].(map[string]any)
	fields, _ := details["fields"].(map[string]any)
	if fields["duration_ms"] == "" {
		t.Fatalf("expected details.fields.duration_ms in %+v", badDurErr)
	}
}

func TestKeysetPaginationListUsersAndListInvites(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.createUser(t, "admin", "secret123", "admin")
	u1 := e.createUser(t, "user1", "secret123", "member")
	u2 := e.createUser(t, "user2", "secret123", "member")
	u3 := e.createUser(t, "user3", "secret123", "member")
	avatar := strconv.FormatInt(u3.ID, 10) + "-abcdef0123456789.jpg"
	avatarHash := strings.Repeat("c", 64)
	if _, err := e.stores.Users.SetAvatar(ctx, u3.ID, &avatar, &avatarHash); err != nil {
		t.Fatal(err)
	}

	inviteSvc := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	for i := 0; i < 3; i++ {
		if _, _, err := inviteSvc.Create(ctx, admin.ID, "member", int64(i+1), nil); err != nil {
			t.Fatal(err)
		}
	}

	usersSvc := newUserService(t, e)
	app, authz := newAuthedEcho(t, e)
	app.GET("/api/v2/servers/:server_id/users", auth.ListUsersHandler(usersSvc), rbacecho.Require(authz, rbac.PermUserRead))
	app.GET("/api/v2/servers/:server_id/invites", auth.InviteListHandler(inviteSvc), rbacecho.Require(authz, rbac.PermInviteManage))
	token := loginToken(t, e, admin.Username, "secret123")

	// Paginate 4 users with limit=2 (ID descending: u3, u2 then u1, admin).
	usersBase := "/api/v2/servers/" + e.serverID + "/users"
	p1Rec := requestMethodWithToken(t, app, http.MethodGet, usersBase+"?limit=2", token, "")
	if p1Rec.Code != http.StatusOK {
		t.Fatalf("users page 1 status = %d, body = %s", p1Rec.Code, p1Rec.Body.String())
	}
	p1 := decodeEnvelopeData(t, p1Rec)
	if p1["total"] != float64(4) {
		t.Fatalf("users page 1 total = %v, want 4", p1["total"])
	}
	p1Items, _ := p1["items"].([]any)
	if len(p1Items) != 2 {
		t.Fatalf("users page 1 len = %d, want 2", len(p1Items))
	}
	firstUser, _ := p1Items[0].(map[string]any)
	if firstUser["id"] != strconv.FormatInt(u3.ID, 10) || firstUser["avatar_hash"] != avatarHash || firstUser["auth_source"] != "local" {
		t.Fatalf("first user item = %+v, want u3 with avatar_hash", firstUser)
	}
	cursor1, ok := p1["next_cursor"].(string)
	if !ok || cursor1 == "" {
		t.Fatalf("users page 1 next_cursor missing: %+v", p1)
	}

	p2Rec := requestMethodWithToken(t, app, http.MethodGet, usersBase+"?limit=2&cursor="+cursor1, token, "")
	if p2Rec.Code != http.StatusOK {
		t.Fatalf("users page 2 status = %d, body = %s", p2Rec.Code, p2Rec.Body.String())
	}
	p2 := decodeEnvelopeData(t, p2Rec)
	p2Items, _ := p2["items"].([]any)
	if len(p2Items) != 2 || p2["next_cursor"] != nil || p2["total"] != float64(4) {
		t.Fatalf("users page 2 = %+v, want 2 items with null next_cursor", p2)
	}
	gotIDs := []string{
		p1Items[0].(map[string]any)["id"].(string),
		p1Items[1].(map[string]any)["id"].(string),
		p2Items[0].(map[string]any)["id"].(string),
		p2Items[1].(map[string]any)["id"].(string),
	}
	wantIDs := []string{
		strconv.FormatInt(u3.ID, 10),
		strconv.FormatInt(u2.ID, 10),
		strconv.FormatInt(u1.ID, 10),
		strconv.FormatInt(admin.ID, 10),
	}
	for i := range wantIDs {
		if gotIDs[i] != wantIDs[i] {
			t.Fatalf("paginated user IDs = %v, want %v", gotIDs, wantIDs)
		}
	}

	// Malformed cursor reports details.fields.cursor (never misattributed to limit).
	badCursorRec := requestMethodWithToken(t, app, http.MethodGet, usersBase+"?cursor=not-a-valid-cursor", token, "")
	if badCursorRec.Code != http.StatusBadRequest {
		t.Fatalf("bad cursor status = %d, want 400", badCursorRec.Code)
	}
	badCursorErr := decodeErrorEnvelope(t, badCursorRec)
	if badCursorErr["code"] != api.CodeInvalidParameters {
		t.Fatalf("bad cursor code = %v, want %s", badCursorErr["code"], api.CodeInvalidParameters)
	}
	cursorFields, _ := badCursorErr["details"].(map[string]any)["fields"].(map[string]any)
	if cursorFields["cursor"] == "" {
		t.Fatalf("bad cursor details.fields = %+v, want cursor key", cursorFields)
	}

	// Paginate 3 invites with limit=2 -> 2 items + cursor, then 1 item + null next_cursor.
	invitesBase := "/api/v2/servers/" + e.serverID + "/invites"
	ip1Rec := requestMethodWithToken(t, app, http.MethodGet, invitesBase+"?limit=2", token, "")
	if ip1Rec.Code != http.StatusOK {
		t.Fatalf("invites page 1 status = %d, body = %s", ip1Rec.Code, ip1Rec.Body.String())
	}
	ip1 := decodeEnvelopeData(t, ip1Rec)
	ip1Items, _ := ip1["items"].([]any)
	invCursor, _ := ip1["next_cursor"].(string)
	if len(ip1Items) != 2 || invCursor == "" || ip1["total"] != float64(3) {
		t.Fatalf("invites page 1 = %+v", ip1)
	}
	firstInv, _ := ip1Items[0].(map[string]any)
	if firstInv["max_uses"] != float64(3) || firstInv["uses_left"] != float64(3) {
		t.Fatalf("newest invite = %+v, want max_uses=3", firstInv)
	}

	ip2Rec := requestMethodWithToken(t, app, http.MethodGet, invitesBase+"?limit=2&cursor="+invCursor, token, "")
	if ip2Rec.Code != http.StatusOK {
		t.Fatalf("invites page 2 status = %d, body = %s", ip2Rec.Code, ip2Rec.Body.String())
	}
	ip2 := decodeEnvelopeData(t, ip2Rec)
	ip2Items, _ := ip2["items"].([]any)
	if len(ip2Items) != 1 || ip2["next_cursor"] != nil || ip2["total"] != float64(3) {
		t.Fatalf("invites page 2 = %+v, want 1 item and null next_cursor", ip2)
	}
}

func TestPrincipalCacheCarriesScopedBindings(t *testing.T) {
	e := newEnv(t)
	user := e.createUser(t, "alice", "secret123", "member")
	group, err := e.stores.Channels.CreateGroup(context.Background(), "Private", 0, "private")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.stores.Roles.InsertBinding(context.Background(), user.ID, "member", "group", &group.ID, nil); err != nil {
		t.Fatal(err)
	}
	snap, err := e.principals.Get(context.Background(), user.ID)
	if err != nil || len(snap.Bindings) != 2 {
		t.Fatalf("bindings = %+v, err = %v", snap.Bindings, err)
	}
	snap.Bindings[0].RoleKey = "changed"
	for i := range snap.Bindings {
		if snap.Bindings[i].GroupID != nil {
			*snap.Bindings[i].GroupID = 999
		}
	}
	again, err := e.principals.Get(context.Background(), user.ID)
	if err != nil || again.Bindings[0].RoleKey == "changed" {
		t.Fatalf("cache aliasing: %+v, err = %v", again.Bindings, err)
	}
	for _, binding := range again.Bindings {
		if binding.GroupID != nil && *binding.GroupID == 999 {
			t.Fatalf("cache scope-ID aliasing: %+v", again.Bindings)
		}
	}
}

var _ = store.ErrNotFound
