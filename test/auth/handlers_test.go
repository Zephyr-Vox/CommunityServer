package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/validation"
)

func newAuthEcho(e *env) *echo.Echo {
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.POST("/api/v1/auth/local/login", auth.LoginHandler(e.svc), auth.IPRateLimit(1))
	app.POST("/api/v1/auth/refresh", auth.RefreshHandler(e.svc))
	app.POST("/api/v1/auth/logout", auth.LogoutHandler(e.svc))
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
	e.createUser(t, "alice", "secret123", "member")

	rec := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := decodeEnvelopeData(t, rec)
	if data["access_token"] == "" || data["refresh_token"] == "" {
		t.Fatal("tokens missing from response")
	}
	user, ok := data["user"].(map[string]any)
	if !ok || user["username"] != "alice" {
		t.Fatalf("user missing from response: %v", data["user"])
	}
}

func TestLoginHandlerMissingDeviceID(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	rec := postJSON(t, app, "/api/v1/auth/local/login", `{"username":"alice","password":"secret123"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestLoginHandlerWrongPassword(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	rec := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "wrong", "dev-1"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestLoginHandlerBanned(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	u := e.createUser(t, "alice", "secret123", "member")
	if err := e.stores.Users.Ban(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}

	rec := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
}

func TestLoginHandlerRateLimit(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	// Protocol v1 IPRateLimit enforces burst >= 5, so 5 failed attempts succeed
	// (returning 401) before the 6th hits 429 with Retry-After.
	for i := range 5 {
		res := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "wrong", "dev-1"))
		if res.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i+1, res.Code)
		}
	}
	sixth := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "wrong", "dev-1"))
	if sixth.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth status = %d, want 429", sixth.Code)
	}
	if sixth.Header().Get("Retry-After") == "" {
		t.Fatal("missing Retry-After header on 429")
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

	login := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	data := decodeEnvelopeData(t, login)
	refreshToken, _ := data["refresh_token"].(string)

	rec := postJSONWithHeaders(t, app, "/api/v1/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-01"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Same key within 30s grace replays cleanly.
	grace := postJSONWithHeaders(t, app, "/api/v1/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-01"})
	if grace.Code != http.StatusOK {
		t.Fatalf("grace replay status = %d, body = %s", grace.Code, grace.Body.String())
	}

	// Different Idempotency-Key reusing the rotated token triggers reuse revocation.
	again := postJSONWithHeaders(t, app, "/api/v1/auth/refresh", `{"refresh_token":"`+refreshToken+`"}`, map[string]string{"Idempotency-Key": "refresh-handler-key-02"})
	if again.Code != http.StatusUnauthorized {
		t.Fatalf("reused refresh status = %d, want 401", again.Code)
	}
}

func TestLogoutHandler(t *testing.T) {
	e := newEnv(t)
	app := newAuthEcho(e)
	e.createUser(t, "alice", "secret123", "member")

	login := postJSON(t, app, "/api/v1/auth/local/login", loginBody("alice", "secret123", "dev-1"))
	data := decodeEnvelopeData(t, login)
	refreshToken, _ := data["refresh_token"].(string)

	rec := postJSON(t, app, "/api/v1/auth/logout", `{"refresh_token":"`+refreshToken+`"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
}
