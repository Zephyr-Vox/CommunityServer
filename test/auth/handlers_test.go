package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/validation"
)

func newAuthEcho(e *env) *echo.Echo {
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.POST("/api/v2/auth/local/login", auth.LoginHandler(e.svc), auth.IPRateLimit(1))
	app.POST("/api/v2/auth/refresh", auth.RefreshHandler(e.svc))
	app.POST("/api/v2/auth/logout", auth.LogoutHandler(e.svc))
	return app
}

func postJSON(t *testing.T, app *echo.Echo, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return postJSONWithHeaders(t, app, path, body, nil)
}

func postJSONWithHeaders(t *testing.T, app *echo.Echo, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func loginBody(username, password, deviceID string) string {
	return `{"username":"` + username + `","password":"` + password + `","device_id":"` + deviceID + `"}`
}

func TestLoginHandler(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	u := e.createUser(t, "alice", "secret123", "member")
	avatar := strconv.FormatInt(u.ID, 10) + "-a1b2c3d4e5f60708.jpg"
	avatarHash := strings.Repeat("a", 64)
	if _, err := e.stores.Users.SetAvatar(context.Background(), u.ID, &avatar, &avatarHash); err != nil {
		t.Fatal(err)
	}

	rec := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := decodeEnvelopeData(t, rec)
	if data["access_token"] == "" || data["refresh_token"] == "" {
		t.Fatal("tokens missing from response")
	}
	if _, ok := data["access_expires_in_ms"].(float64); !ok {
		t.Fatalf("access_expires_in_ms missing: %+v", data)
	}
	if _, ok := data["access_expires_at"].(float64); !ok {
		t.Fatalf("access_expires_at missing: %+v", data)
	}
	if _, ok := data["server_time"].(float64); !ok {
		t.Fatalf("server_time missing: %+v", data)
	}
	user, ok := data["user"].(map[string]any)
	if !ok {
		t.Fatalf("user missing from response: %v", data["user"])
	}
	if user["id"] != strconv.FormatInt(u.ID, 10) || user["auth_source"] != "local" || user["username"] != "alice" || user["avatar"] != avatar || user["avatar_hash"] != avatarHash {
		t.Fatalf("unexpected user DTO: %+v", user)
	}
}

func TestLoginHandlerMissingDeviceID(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	rec := postJSON(t, app, "/api/v2/auth/local/login", `{"username":"alice","password":"secret123"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeInvalidParameters || errEnv["retryable"] != false {
		t.Fatalf("error envelope = %+v, want %s", errEnv, api.CodeInvalidParameters)
	}
	details, ok := errEnv["details"].(map[string]any)
	if !ok {
		t.Fatalf("details missing: %+v", errEnv)
	}
	fields, ok := details["fields"].(map[string]any)
	if !ok || fields["device_id"] == "" {
		t.Fatalf("details.fields.device_id missing: %+v", details)
	}
}

func TestLoginHandlerWrongPassword(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	rec := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "wrong", "dev-1"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeInvalidCredentials || errEnv["retryable"] != false {
		t.Fatalf("error envelope = %+v, want %s", errEnv, api.CodeInvalidCredentials)
	}
}

func TestLoginHandlerBanned(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	u := e.createUser(t, "alice", "secret123", "member")
	if err := e.stores.Users.Ban(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}

	rec := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeAccountBanned || errEnv["retryable"] != false {
		t.Fatalf("error envelope = %+v, want %s", errEnv, api.CodeAccountBanned)
	}
}

func TestLoginHandlerRateLimit(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	// Protocol v2 IPRateLimit enforces burst >= 5, so 5 failed attempts succeed
	// (returning 401) before the 6th hits 429 with Retry-After and retryable=true.
	for i := range 5 {
		res := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "wrong", "dev-1"))
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, res.Code)
		}
	}
	sixth := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "wrong", "dev-1"))
	if sixth.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth status = %d, want 429", sixth.Code)
	}
	if sixth.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header on 429")
	}
	errEnv := decodeErrorEnvelope(t, sixth)
	if errEnv["code"] != api.CodeRateLimited || errEnv["retryable"] != true {
		t.Fatalf("rate limit error envelope = %+v, want %s retryable=true", errEnv, api.CodeRateLimited)
	}
}

func TestIPRateLimitDoesNotInvokeRejectedRequest(t *testing.T) {
	app := echo.New()
	var calls atomic.Int64
	app.GET("/limited", func(c *echo.Context) error {
		calls.Add(1)
		return c.NoContent(http.StatusNoContent)
	}, auth.IPRateLimit(1))
	for i := range 6 {
		want := http.StatusNoContent
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		req := httptest.NewRequest(http.MethodGet, "/limited", nil)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("request %d status = %d, want %d", i+1, rec.Code, want)
		}
	}
	if calls.Load() != 5 {
		t.Fatalf("next handler calls = %d, want 5", calls.Load())
	}
}

func TestRefreshHandler(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	login := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	data := decodeEnvelopeData(t, login)
	refreshToken, _ := data["refresh_token"].(string)

	// Missing Idempotency-Key returns 400 request.invalid_parameters with details.fields.
	noKey := postJSON(t, app, "/api/v2/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`)
	if noKey.Code != http.StatusBadRequest {
		t.Fatalf("missing Idempotency-Key status = %d, want 400", noKey.Code)
	}
	noKeyErr := decodeErrorEnvelope(t, noKey)
	if noKeyErr["code"] != api.CodeInvalidParameters {
		t.Fatalf("missing key code = %v, want %s", noKeyErr["code"], api.CodeInvalidParameters)
	}

	rec := postJSONWithHeaders(t, app, "/api/v2/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-01"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rot1 := decodeEnvelopeData(t, rec)
	rot1Token, _ := rot1["refresh_token"].(string)
	if rot1Token == "" || rot1Token == refreshToken {
		t.Fatalf("first rotation failed: %+v", rot1)
	}

	// Same key within 30s SQLite grace mints a fresh token pair cleanly.
	grace := postJSONWithHeaders(t, app, "/api/v2/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-01"})
	if grace.Code != http.StatusOK {
		t.Fatalf("grace replay status = %d, body = %s", grace.Code, grace.Body.String())
	}
	rot2 := decodeEnvelopeData(t, grace)
	if rot2["refresh_token"] == "" || rot2["refresh_token"] == refreshToken || rot2["refresh_token"] == rot1Token {
		t.Fatalf("grace replay must mint fresh refresh token: %+v", rot2)
	}

	// Different Idempotency-Key reusing the rotated token triggers 401 auth.refresh_reused.
	again := postJSONWithHeaders(t, app, "/api/v2/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-02"})
	if again.Code != http.StatusUnauthorized {
		t.Fatalf("reused refresh status = %d, want 401", again.Code)
	}
	againErr := decodeErrorEnvelope(t, again)
	if againErr["code"] != api.CodeRefreshReused || againErr["retryable"] != false {
		t.Fatalf("reused refresh error = %+v, want %s", againErr, api.CodeRefreshReused)
	}
}

func TestLogoutHandler(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	// Logout via refresh_token body returns 204 No Content with empty body.
	login := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	data := decodeEnvelopeData(t, login)
	refreshToken, _ := data["refresh_token"].(string)

	rec := postJSON(t, app, "/api/v2/auth/logout", `{"refresh_token":"`+refreshToken+`"}`)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("logout body status = %d body=%q, want 204 empty", rec.Code, rec.Body.String())
	}
	assertNoV1Headers(t, rec)

	// Logout via Authorization Bearer token with empty body also returns 204.
	login2 := postJSON(t, app, "/api/v2/auth/local/login", loginBody("alice", "secret123", "dev-2"))
	data2 := decodeEnvelopeData(t, login2)
	accessToken, _ := data2["access_token"].(string)
	rec2 := postJSONWithHeaders(t, app, "/api/v2/auth/logout", "", map[string]string{
		echo.HeaderAuthorization: "Bearer " + accessToken,
	})
	if rec2.Code != http.StatusNoContent || rec2.Body.Len() != 0 {
		t.Fatalf("logout bearer status = %d body=%q, want 204 empty", rec2.Code, rec2.Body.String())
	}
}
