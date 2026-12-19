package auth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/validation"
	"zephyr.vox/server/ce/internal/zephyrpass"
)

// spyTicketVerifier simulates a verified-mode remote TicketVerifier (where
// Verify atomically consumes the single-use ticket and returns consumeFn=nil)
// while recording every invocation.
type spyTicketVerifier struct {
	calls  atomic.Int32
	result zephyrpass.VerifiedTicket
	err    error
}

func (v *spyTicketVerifier) Verify(_ context.Context, _, expectedAudience, _ string) (zephyrpass.VerifiedTicket, zephyrpass.ConsumeFunc, error) {
	v.calls.Add(1)
	if v.err != nil {
		return zephyrpass.VerifiedTicket{}, nil, v.err
	}
	res := v.result
	if res.Audience == "" {
		res.Audience = expectedAudience
	}
	return res, nil, nil
}

// buildUnsignedTestTicket constructs a 3-segment JWT string with the given sub
// claim so unverified sub pre-checks can inspect it without signature setup.
func buildUnsignedTestTicket(sub string) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"zephyrpass-ticket+jwt","kid":"test-1"}`))
	payloadJSON, _ := json.Marshal(map[string]any{
		"sub": sub,
		"jti": "jti-" + sub,
		"ver": 1,
	})
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	sig := base64.RawURLEncoding.EncodeToString([]byte("test-signature"))
	return header + "." + payload + "." + sig
}

// newAccountMutationRuntime builds a full StateMutationRuntime wired with
// durable command and registration idempotency over e.stores.
func newAccountMutationRuntime(t *testing.T, e *env) *auth.StateMutationRuntime {
	t.Helper()
	ctx := context.Background()
	state, err := realtime.NewStateStore(ctx, e.stores)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), e.clock.get)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, e.stores.IDGenerator(), func(err error) {
		t.Errorf("sequencer fatal: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sequencer.Close(context.Background()) })

	runtime, err := auth.NewStateMutationRuntime(e.stores, e.principals, state, sequencer, realtime.NewMutationGate())
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewRequestIdentitySigner(e.secret)
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(e.stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	regDurable, err := realtime.NewDurableRegistrationIdempotency(e.stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	runtime.SetDurableIdempotency(durable)
	runtime.SetRegistrationDurableIdempotency(regDurable)
	return runtime
}

func TestActivationLocal1RTTAndDurableReplayWithoutPersistingTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	runtime := newAccountMutationRuntime(t, e)

	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetStateCommandRuntime(runtime)
	code, pending, err := mgr.EnsureCode(ctx)
	if err != nil || !pending {
		t.Fatalf("EnsureCode = (%q, %v, %v)", code, pending, err)
	}

	buildApp := func(m *auth.ActivationManager) *echo.Echo {
		app := echo.New()
		app.Validator = validation.New()
		app.HTTPErrorHandler = newErrorHandler()
		app.POST("/api/v2/admin/activate/local", auth.ActivateHandler(m, e.svc))
		app.POST("/api/v2/auth/refresh", auth.RefreshHandler(e.svc))
		app.GET("/api/v2/me", auth.MeHandler(e.stores.Users),
			newJWTMiddleware(e.secret, e.serverID),
			rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)),
		)
		return app
	}

	app := buildApp(mgr)
	const idemKey = "activate-local-idem-0001"
	const password = "OwnerPassword123"

	// Missing device_id is rejected with 400 request.invalid_parameters.
	missingDev := postJSONWithHeaders(t, app, "/api/v2/admin/activate/local",
		`{"code":"`+code+`","username":"owner1","password":"`+password+`","nickname":"Owner"}`,
		map[string]string{"Idempotency-Key": idemKey},
	)
	if missingDev.Code != http.StatusBadRequest {
		t.Fatalf("missing device_id status = %d, want 400, body = %s", missingDev.Code, missingDev.Body.String())
	}
	missingErr := decodeErrorEnvelope(t, missingDev)
	if missingErr["code"] != api.CodeInvalidParameters {
		t.Fatalf("missing device_id code = %v, want %s", missingErr["code"], api.CodeInvalidParameters)
	}
	missingFields, _ := missingErr["details"].(map[string]any)["fields"].(map[string]any)
	if missingFields["device_id"] == "" {
		t.Fatalf("expected details.fields.device_id in %+v", missingErr)
	}

	// Valid 1-RTT activation returns 201 LoginResponse.
	body := `{"code":"` + code + `","username":"owner1","password":"` + password + `","nickname":"Owner","device_id":"dev-owner-1"}`
	rec := postJSONWithHeaders(t, app, "/api/v2/admin/activate/local", body, map[string]string{"Idempotency-Key": idemKey})
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate status = %d, want 201, body = %s", rec.Code, rec.Body.String())
	}
	first := decodeEnvelopeData(t, rec)
	firstAccess, _ := first["access_token"].(string)
	firstRefresh, _ := first["refresh_token"].(string)
	firstUser, _ := first["user"].(map[string]any)
	ownerID, _ := firstUser["id"].(string)
	if firstAccess == "" || firstRefresh == "" || ownerID == "" || firstUser["auth_source"] != "local" {
		t.Fatalf("unexpected 1-RTT activation response: %+v", first)
	}
	if _, hasAvatarHash := firstUser["avatar_hash"]; !hasAvatarHash {
		t.Fatalf("activation user missing avatar_hash: %+v", firstUser)
	}

	// Verify SQLite activation_idempotency persists ONLY non-secret user_id reference (no tokens, no password).
	var storedBody string
	if err := e.conn.QueryRow(`SELECT result_body FROM activation_idempotency WHERE idempotency_key = ?`, idemKey).Scan(&storedBody); err != nil {
		t.Fatalf("query activation_idempotency: %v", err)
	}
	for _, secret := range []string{firstAccess, firstRefresh, password, "access_token", "refresh_token"} {
		if strings.Contains(storedBody, secret) {
			t.Fatalf("activation_idempotency leaked secret %q in result_body: %s", secret, storedBody)
		}
	}
	if !strings.Contains(storedBody, ownerID) {
		t.Fatalf("activation_idempotency result_body = %s, want user_id %q", storedBody, ownerID)
	}

	// Durable replay across a fresh ActivationManager re-issues fresh tokens for the same owner.
	freshMgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	freshMgr.SetStateCommandRuntime(runtime)
	replayApp := buildApp(freshMgr)

	replayRec := postJSONWithHeaders(t, replayApp, "/api/v2/admin/activate/local", body, map[string]string{"Idempotency-Key": idemKey})
	if replayRec.Code != http.StatusCreated {
		t.Fatalf("activation replay status = %d, want 201, body = %s", replayRec.Code, replayRec.Body.String())
	}
	replayed := decodeEnvelopeData(t, replayRec)
	replayAccess, _ := replayed["access_token"].(string)
	replayRefresh, _ := replayed["refresh_token"].(string)
	replayUser, _ := replayed["user"].(map[string]any)
	if replayUser["id"] != ownerID {
		t.Fatalf("replay user id = %v, want %q", replayUser["id"], ownerID)
	}
	if replayAccess == "" || replayRefresh == "" || replayRefresh == firstRefresh {
		t.Fatalf("replay must mint fresh refresh token: first=%q replay=%q", firstRefresh, replayRefresh)
	}

	// Freshly re-issued tokens work on authenticated HTTP routes and refresh.
	meRec := requestMethodWithToken(t, replayApp, http.MethodGet, "/api/v2/me", replayAccess, "")
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/me with replayed access token = %d, body = %s", meRec.Code, meRec.Body.String())
	}
	refRec := postJSONWithHeaders(t, replayApp, "/api/v2/auth/refresh",
		`{"refresh_token":"`+replayRefresh+`"}`,
		map[string]string{"Idempotency-Key": "refresh-after-act-0001"},
	)
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v2/auth/refresh with replayed refresh token = %d, body = %s", refRec.Code, refRec.Body.String())
	}

	// Reusing the same Idempotency-Key with a different payload returns 409 request.idempotency_mismatch.
	mismatchBody := `{"code":"` + code + `","username":"owner1","password":"` + password + `","nickname":"Owner","device_id":"dev-other"}`
	mismatchRec := postJSONWithHeaders(t, replayApp, "/api/v2/admin/activate/local", mismatchBody, map[string]string{"Idempotency-Key": idemKey})
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("mismatch replay status = %d, want 409, body = %s", mismatchRec.Code, mismatchRec.Body.String())
	}
	mismatchErr := decodeErrorEnvelope(t, mismatchRec)
	if mismatchErr["code"] != api.CodeIdempotencyMismatch {
		t.Fatalf("mismatch error = %+v, want %s", mismatchErr, api.CodeIdempotencyMismatch)
	}
}

func TestActivationZephyrPass1RTTAndDurableReplayWithoutPersistingTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	runtime := newAccountMutationRuntime(t, e)

	verifier := &spyTicketVerifier{
		result: zephyrpass.VerifiedTicket{
			Sub:            "88001",
			JTI:            "jti-zp-owner-1",
			AuthVersion:    1,
			ProfileVersion: 1,
			ExpiresAtMS:    e.clock.get() + time.Minute.Milliseconds(),
			Profile: zephyrpass.Profile{
				Username: "zpowner",
				Nickname: "ZP Owner",
			},
		},
	}

	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetAuthMode(auth.AuthModeHybrid)
	mgr.SetZephyrPassVerifier(verifier)
	mgr.SetStateCommandRuntime(runtime)
	code, pending, err := mgr.EnsureCode(ctx)
	if err != nil || !pending {
		t.Fatalf("EnsureCode = (%q, %v, %v)", code, pending, err)
	}

	buildApp := func(m *auth.ActivationManager) *echo.Echo {
		app := echo.New()
		app.Validator = validation.New()
		app.HTTPErrorHandler = newErrorHandler()
		app.POST("/api/v2/admin/activate/zephyrpass", auth.ActivateZephyrPassHandler(m, e.svc))
		return app
	}
	app := buildApp(mgr)
	rawTicket := buildUnsignedTestTicket("88001")

	// Wrong activation code must fail BEFORE verifying or burning the ticket.
	wrongCode := postJSONWithHeaders(t, app, "/api/v2/admin/activate/zephyrpass",
		`{"code":"AAAAAAAAAAAAAAAA","ticket":"`+rawTicket+`","device_id":"dev-zp-owner"}`,
		map[string]string{"Idempotency-Key": "activate-zp-wrong-0001"},
	)
	if wrongCode.Code != http.StatusForbidden {
		t.Fatalf("wrong activation code status = %d, want 403", wrongCode.Code)
	}
	wrongErr := decodeErrorEnvelope(t, wrongCode)
	if wrongErr["code"] != api.CodeActivationInvalid {
		t.Fatalf("wrong code error = %+v, want %s", wrongErr, api.CodeActivationInvalid)
	}
	if verifier.calls.Load() != 0 {
		t.Fatalf("verifier calls on wrong code = %d, want 0", verifier.calls.Load())
	}

	// Valid 1-RTT ZephyrPass activation returns 201 LoginResponse.
	const idemKey = "activate-zp-idem-00001"
	body := `{"code":"` + code + `","ticket":"` + rawTicket + `","device_id":"dev-zp-owner"}`
	rec := postJSONWithHeaders(t, app, "/api/v2/admin/activate/zephyrpass", body, map[string]string{"Idempotency-Key": idemKey})
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate zephyrpass status = %d, want 201, body = %s", rec.Code, rec.Body.String())
	}
	first := decodeEnvelopeData(t, rec)
	firstAccess, _ := first["access_token"].(string)
	firstRefresh, _ := first["refresh_token"].(string)
	firstUser, _ := first["user"].(map[string]any)
	ownerID, _ := firstUser["id"].(string)
	if firstAccess == "" || firstRefresh == "" || ownerID == "" || firstUser["auth_source"] != "zephyrpass" {
		t.Fatalf("unexpected zephyrpass activation response: %+v", first)
	}
	if verifier.calls.Load() != 1 {
		t.Fatalf("verifier calls after activation = %d, want 1", verifier.calls.Load())
	}

	// SQLite activation_idempotency must not contain plaintext tokens or raw ticket.
	var storedBody string
	if err := e.conn.QueryRow(`SELECT result_body FROM activation_idempotency WHERE idempotency_key = ?`, idemKey).Scan(&storedBody); err != nil {
		t.Fatalf("query activation_idempotency: %v", err)
	}
	for _, secret := range []string{firstAccess, firstRefresh, rawTicket, "access_token", "refresh_token"} {
		if strings.Contains(storedBody, secret) {
			t.Fatalf("activation_idempotency leaked secret %q in result_body: %s", secret, storedBody)
		}
	}

	// Replay on fresh ActivationManager returns 201 with fresh tokens and zero extra verifier calls.
	freshMgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	freshMgr.SetAuthMode(auth.AuthModeHybrid)
	freshMgr.SetZephyrPassVerifier(verifier)
	freshMgr.SetStateCommandRuntime(runtime)

	replayRec := postJSONWithHeaders(t, buildApp(freshMgr), "/api/v2/admin/activate/zephyrpass", body, map[string]string{"Idempotency-Key": idemKey})
	if replayRec.Code != http.StatusCreated {
		t.Fatalf("zephyrpass replay status = %d, want 201, body = %s", replayRec.Code, replayRec.Body.String())
	}
	replayed := decodeEnvelopeData(t, replayRec)
	replayRefresh, _ := replayed["refresh_token"].(string)
	replayUser, _ := replayed["user"].(map[string]any)
	if replayUser["id"] != ownerID || replayRefresh == "" || replayRefresh == firstRefresh {
		t.Fatalf("unexpected zephyrpass replay response: %+v", replayed)
	}
	if verifier.calls.Load() != 1 {
		t.Fatalf("verifier calls after durable replay = %d, want 1", verifier.calls.Load())
	}
}

func TestLocalRegistration1RTTInviteOnlyAndDurableReplayWithoutPersistingTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	runtime := newAccountMutationRuntime(t, e)
	admin := e.createUser(t, "admin", "secret123", "admin")

	inviteSvc := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	inviteCode, inv, err := inviteSvc.Create(ctx, admin.ID, "member", 1, nil)
	if err != nil {
		t.Fatal(err)
	}

	regSvc := auth.NewRegisterService(e.stores, auth.RegistrationInviteOnly)
	regSvc.SetStateCommandRuntime(runtime)

	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.POST("/api/v2/auth/local/register", auth.RegisterHandler(regSvc, e.svc))
	app.POST("/api/v2/auth/refresh", auth.RefreshHandler(e.svc))
	app.GET("/api/v2/me", auth.MeHandler(e.stores.Users),
		newJWTMiddleware(e.secret, e.serverID),
		rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)),
	)

	// Missing device_id returns 400 request.invalid_parameters naming device_id.
	noDev := postJSONWithHeaders(t, app, "/api/v2/auth/local/register",
		`{"username":"newbie1","password":"Password123","invite":"`+inviteCode+`"}`,
		map[string]string{"Idempotency-Key": "register-nodev-key-001"},
	)
	if noDev.Code != http.StatusBadRequest {
		t.Fatalf("missing device_id status = %d, want 400", noDev.Code)
	}
	noDevErr := decodeErrorEnvelope(t, noDev)
	noDevFields, _ := noDevErr["details"].(map[string]any)["fields"].(map[string]any)
	if noDevErr["code"] != api.CodeInvalidParameters || noDevFields["device_id"] == "" {
		t.Fatalf("missing device_id error = %+v", noDevErr)
	}

	// Missing invite on invite_only server returns 400 auth.invite_required.
	noInvite := postJSONWithHeaders(t, app, "/api/v2/auth/local/register",
		`{"username":"newbie1","password":"Password123","device_id":"dev-reg-1"}`,
		map[string]string{"Idempotency-Key": "register-noinv-key-001"},
	)
	if noInvite.Code != http.StatusBadRequest {
		t.Fatalf("missing invite status = %d, want 400, body = %s", noInvite.Code, noInvite.Body.String())
	}
	noInvErr := decodeErrorEnvelope(t, noInvite)
	if noInvErr["code"] != api.CodeInviteRequired || noInvErr["retryable"] != false {
		t.Fatalf("missing invite error = %+v, want %s", noInvErr, api.CodeInviteRequired)
	}

	// Valid 1-RTT registration with single-use invite returns 201 LoginResponse.
	const idemKey = "register-valid-key-001"
	const password = "RegPassword123"
	body := `{"username":"newbie1","password":"` + password + `","nickname":"Newbie","invite":"` + inviteCode + `","device_id":"dev-reg-1"}`
	rec := postJSONWithHeaders(t, app, "/api/v2/auth/local/register", body, map[string]string{"Idempotency-Key": idemKey})
	if rec.Code != http.StatusCreated {
		t.Fatalf("register status = %d, want 201, body = %s", rec.Code, rec.Body.String())
	}
	first := decodeEnvelopeData(t, rec)
	firstAccess, _ := first["access_token"].(string)
	firstRefresh, _ := first["refresh_token"].(string)
	firstUser, _ := first["user"].(map[string]any)
	userID, _ := firstUser["id"].(string)
	if firstAccess == "" || firstRefresh == "" || userID == "" || firstUser["auth_source"] != "local" || firstUser["username"] != "newbie1" {
		t.Fatalf("unexpected 1-RTT register response: %+v", first)
	}

	// Single-use invite is now spent (uses_left == 0).
	listedInvites, _, _, err := inviteSvc.List(ctx, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range listedInvites {
		if row.ID == inv.ID && row.UsesLeft != 0 {
			t.Fatalf("invite uses_left = %d, want 0", row.UsesLeft)
		}
	}

	// Verify SQLite registration_idempotency persists NO plaintext tokens or password.
	var storedBody string
	if err := e.conn.QueryRow(`SELECT result_body FROM registration_idempotency WHERE idempotency_key = ?`, idemKey).Scan(&storedBody); err != nil {
		t.Fatalf("query registration_idempotency: %v", err)
	}
	for _, secret := range []string{firstAccess, firstRefresh, password, "access_token", "refresh_token"} {
		if strings.Contains(storedBody, secret) {
			t.Fatalf("registration_idempotency leaked secret %q in result_body: %s", secret, storedBody)
		}
	}
	if !strings.Contains(storedBody, userID) {
		t.Fatalf("registration_idempotency result_body = %s, want user_id %q", storedBody, userID)
	}

	// Durable idempotent replay succeeds even after single-use invite is spent and mints fresh tokens.
	replayRec := postJSONWithHeaders(t, app, "/api/v2/auth/local/register", body, map[string]string{"Idempotency-Key": idemKey})
	if replayRec.Code != http.StatusCreated {
		t.Fatalf("register replay status = %d, want 201, body = %s", replayRec.Code, replayRec.Body.String())
	}
	replayed := decodeEnvelopeData(t, replayRec)
	replayAccess, _ := replayed["access_token"].(string)
	replayRefresh, _ := replayed["refresh_token"].(string)
	replayUser, _ := replayed["user"].(map[string]any)
	if replayUser["id"] != userID {
		t.Fatalf("register replay user id = %v, want %q", replayUser["id"], userID)
	}
	if replayAccess == "" || replayRefresh == "" || replayRefresh == firstRefresh {
		t.Fatalf("register replay must mint fresh refresh token: first=%q replay=%q", firstRefresh, replayRefresh)
	}

	// Freshly re-issued tokens work on /api/v2/me and /api/v2/auth/refresh.
	meRec := requestMethodWithToken(t, app, http.MethodGet, "/api/v2/me", replayAccess, "")
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/me with replayed registration token = %d, body = %s", meRec.Code, meRec.Body.String())
	}
	refRec := postJSONWithHeaders(t, app, "/api/v2/auth/refresh",
		`{"refresh_token":"`+replayRefresh+`"}`,
		map[string]string{"Idempotency-Key": "refresh-after-reg-0001"},
	)
	if refRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v2/auth/refresh with replayed registration token = %d, body = %s", refRec.Code, refRec.Body.String())
	}

	// Reusing the same Idempotency-Key with a different payload returns 409 request.idempotency_mismatch.
	mismatchRec := postJSONWithHeaders(t, app, "/api/v2/auth/local/register",
		`{"username":"newbie2","password":"`+password+`","nickname":"Newbie","invite":"`+inviteCode+`","device_id":"dev-reg-1"}`,
		map[string]string{"Idempotency-Key": idemKey},
	)
	if mismatchRec.Code != http.StatusConflict {
		t.Fatalf("register mismatch status = %d, want 409, body = %s", mismatchRec.Code, mismatchRec.Body.String())
	}
	mismatchErr := decodeErrorEnvelope(t, mismatchRec)
	if mismatchErr["code"] != api.CodeIdempotencyMismatch {
		t.Fatalf("register mismatch error = %+v, want %s", mismatchErr, api.CodeIdempotencyMismatch)
	}
}

func TestZephyrPassLoginVerifiedModeInviteRequiredBeforeCallingVerifier(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.createUser(t, "admin", "secret123", "admin")

	inviteSvc := auth.NewInviteService(e.stores, e.principals, e.clock.get)
	inviteCode, _, err := inviteSvc.Create(ctx, admin.ID, "member", 1, nil)
	if err != nil {
		t.Fatal(err)
	}

	verifier := &spyTicketVerifier{
		result: zephyrpass.VerifiedTicket{
			Sub:            "77001",
			JTI:            "jti-77001-1",
			AuthVersion:    1,
			ProfileVersion: 1,
			ExpiresAtMS:    e.clock.get() + time.Minute.Milliseconds(),
			Profile: zephyrpass.Profile{
				Username: "zpalice",
				Nickname: "ZP Alice",
			},
		},
	}
	zpSvc := auth.NewZephyrPassService(e.stores, e.svc, e.principals, verifier, auth.AuthModeHybrid, auth.RegistrationInviteOnly)

	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.POST("/api/v2/auth/zephyrpass/login", auth.ZephyrPassLoginHandler(zpSvc))

	rawTicket := buildUnsignedTestTicket("77001")

	// First-time user without invite on invite_only server must receive
	// 400 auth.invite_required BEFORE calling remote TicketVerifier.Verify.
	noInviteRec := postJSON(t, app, "/api/v2/auth/zephyrpass/login",
		`{"ticket":"`+rawTicket+`","device_id":"dev-zp-1"}`,
	)
	if noInviteRec.Code != http.StatusBadRequest {
		t.Fatalf("missing invite status = %d, want 400, body = %s", noInviteRec.Code, noInviteRec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, noInviteRec)
	if errEnv["code"] != api.CodeInviteRequired || errEnv["retryable"] != false {
		t.Fatalf("missing invite error = %+v, want %s", errEnv, api.CodeInviteRequired)
	}
	if verifier.calls.Load() != 0 {
		t.Fatalf("TicketVerifier.Verify called %d times before invite check, want 0 (must not burn single-use ticket)", verifier.calls.Load())
	}

	// Retrying with the valid invite calls the verifier once and logs in.
	withInviteRec := postJSON(t, app, "/api/v2/auth/zephyrpass/login",
		`{"ticket":"`+rawTicket+`","device_id":"dev-zp-1","invite":"`+inviteCode+`"}`,
	)
	if withInviteRec.Code != http.StatusOK {
		t.Fatalf("login with invite status = %d, want 200, body = %s", withInviteRec.Code, withInviteRec.Body.String())
	}
	loginData := decodeEnvelopeData(t, withInviteRec)
	userObj, _ := loginData["user"].(map[string]any)
	if userObj["auth_source"] != "zephyrpass" || userObj["username"] != "zpalice" {
		t.Fatalf("unexpected zephyrpass login user: %+v", userObj)
	}
	if verifier.calls.Load() != 1 {
		t.Fatalf("verifier calls after login with invite = %d, want 1", verifier.calls.Load())
	}

	// Subsequent login by the now-existing member works WITHOUT an invite.
	existingRec := postJSON(t, app, "/api/v2/auth/zephyrpass/login",
		`{"ticket":"`+rawTicket+`","device_id":"dev-zp-2"}`,
	)
	if existingRec.Code != http.StatusOK {
		t.Fatalf("existing member login without invite status = %d, want 200, body = %s", existingRec.Code, existingRec.Body.String())
	}
	if verifier.calls.Load() != 2 {
		t.Fatalf("verifier calls after existing member login = %d, want 2", verifier.calls.Load())
	}
}

func TestSyncProfileOnLocalAccountReturnsManagedLocally(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	localUser := e.createUser(t, "localalice", "secret123", "member")
	localToken := loginToken(t, e, localUser.Username, "secret123")

	verifier := &spyTicketVerifier{
		result: zephyrpass.VerifiedTicket{
			Sub:            "99001",
			JTI:            "jti-sync-1",
			AuthVersion:    1,
			ProfileVersion: 2,
			ExpiresAtMS:    e.clock.get() + time.Minute.Milliseconds(),
			Profile: zephyrpass.Profile{
				Username: "zpbob_updated",
				Nickname: "ZP Bob Updated",
			},
		},
	}
	zpSvc := auth.NewZephyrPassService(e.stores, e.svc, e.principals, verifier, auth.AuthModeHybrid, auth.RegistrationOpen)

	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.Use(newJWTMiddleware(e.secret, e.serverID))
	app.Use(rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)))
	app.POST("/api/v2/me/profile/sync", auth.SyncProfileHandler(zpSvc))

	// Local account attempting POST /api/v2/me/profile/sync receives 403 auth.managed_locally
	// before calling the remote verifier.
	localRec := requestMethodWithToken(t, app, http.MethodPost, "/api/v2/me/profile/sync", localToken,
		`{"ticket":"`+buildUnsignedTestTicket("99001")+`"}`,
	)
	if localRec.Code != http.StatusForbidden {
		t.Fatalf("local profile sync status = %d, want 403, body = %s", localRec.Code, localRec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, localRec)
	if errEnv["code"] != api.CodeManagedLocally || errEnv["retryable"] != false {
		t.Fatalf("local profile sync error = %+v, want %s", errEnv, api.CodeManagedLocally)
	}
	if verifier.calls.Load() != 0 {
		t.Fatalf("verifier calls for local account sync = %d, want 0", verifier.calls.Load())
	}

	// ZephyrPass account calling POST /api/v2/me/profile/sync succeeds and returns updated UserAccount.
	zpUser, _, err := e.stores.Users.CreateZephyrPassUser(ctx, "99001", "zpbob", "ZP Bob", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.stores.Roles.InsertBinding(ctx, zpUser.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	zpPair, err := e.svc.IssueSession(ctx, zpUser, "dev-zp-sync")
	if err != nil {
		t.Fatal(err)
	}
	zpRec := requestMethodWithToken(t, app, http.MethodPost, "/api/v2/me/profile/sync", zpPair.AccessToken,
		`{"ticket":"`+buildUnsignedTestTicket("99001")+`"}`,
	)
	if zpRec.Code != http.StatusOK {
		t.Fatalf("zephyrpass profile sync status = %d, want 200, body = %s", zpRec.Code, zpRec.Body.String())
	}
	synced := decodeEnvelopeData(t, zpRec)
	if synced["id"] != strconv.FormatInt(zpUser.ID, 10) || synced["auth_source"] != "zephyrpass" || synced["username"] != "zpbob_updated" || synced["nickname"] != "ZP Bob Updated" {
		t.Fatalf("synced UserAccount = %+v", synced)
	}
	if _, hasAvatarHash := synced["avatar_hash"]; !hasAvatarHash {
		t.Fatalf("synced UserAccount missing avatar_hash: %+v", synced)
	}
	if verifier.calls.Load() != 1 {
		t.Fatalf("verifier calls after zephyrpass sync = %d, want 1", verifier.calls.Load())
	}
}
