package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/store"
)

var activationCodeRe = regexp.MustCompile(`^[A-Z2-7]{16}$`)

func TestEnsureActivationCode(t *testing.T) {
	app := newTestApp(t)
	ctx := context.Background()

	code, ok, err := app.EnsureActivationCode(ctx)
	if err != nil || !ok {
		t.Fatalf("EnsureActivationCode = (_, %v, %v), want ok", ok, err)
	}
	if !activationCodeRe.MatchString(code) {
		t.Fatalf("code = %q, want 16 base32 chars", code)
	}

	// While a code is pending the manager keeps it but never returns the
	// plaintext twice.
	code2, ok2, err := app.EnsureActivationCode(ctx)
	if err != nil || !ok2 || code2 != "" {
		t.Fatalf("second EnsureActivationCode = (%q, %v, %v), want pending without plaintext", code2, ok2, err)
	}

	// Redeem the code through the 1-RTT API, returning LoginResponse directly.
	req := httptest.NewRequest(http.MethodPost, "/api/v2/admin/activate/local",
		strings.NewReader(`{"code":"`+code+`","username":"boss","password":"secret123","device_id":"activate-dev-1"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	req.Header.Set("Idempotency-Key", "activate-owner-0001")
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := dataOf(t, rec)
	if tok, _ := data["access_token"].(string); tok == "" {
		t.Fatalf("1-RTT activate missing access_token: %+v", data)
	}
	if rtok, _ := data["refresh_token"].(string); rtok == "" {
		t.Fatalf("1-RTT activate missing refresh_token: %+v", data)
	}
	user, _ := data["user"].(map[string]any)
	if user["username"] != "boss" || user["auth_source"] != "local" {
		t.Fatalf("1-RTT activate user = %+v", user)
	}

	_, ok3, err := app.EnsureActivationCode(ctx)
	if err != nil || ok3 {
		t.Fatalf("EnsureActivationCode after activation = (_, %v, %v), want no pending code", ok3, err)
	}
}

func TestActivationResponseLossReplaysAfterRestart(t *testing.T) {
	dir := t.TempDir()
	app := newAppAt(t, dir)
	code, pending, err := app.EnsureActivationCode(context.Background())
	if err != nil || !pending {
		t.Fatalf("EnsureActivationCode = (_, %t, %v)", pending, err)
	}
	const key = "activate-replay-0001"
	body := `{"code":"` + code + `","username":"boss","password":"secret123","nickname":"Boss","device_id":"dev-boss"}`
	first := postJSONIdempotency(t, app, "/api/v2/admin/activate/local", key, body)
	if first.Code != http.StatusCreated {
		t.Fatalf("first activation = %d %s", first.Code, first.Body.String())
	}
	for _, legacy := range []string{"X-Zephyr-Command-ID", "X-Zephyr-State-Cursor", "X-Zephyr-State-Epoch", "X-Zephyr-State-GEID", "X-Zephyr-Sync-Required"} {
		if first.Header().Get(legacy) != "" {
			t.Fatalf("unexpected legacy header %s=%q", legacy, first.Header().Get(legacy))
		}
	}
	firstData := dataOf(t, first)
	firstAccess, _ := firstData["access_token"].(string)
	firstRefresh, _ := firstData["refresh_token"].(string)
	firstUser, _ := firstData["user"].(map[string]any)
	firstUserID, _ := firstUser["id"].(string)
	if firstAccess == "" || firstRefresh == "" || firstUserID == "" {
		t.Fatalf("first 1-RTT activation incomplete: %+v", firstData)
	}
	if err := app.Close(); err != nil {
		t.Fatal(err)
	}

	restarted := newAppAt(t, dir)
	replay := postJSONIdempotency(t, restarted, "/api/v2/admin/activate/local", key, body)
	if replay.Code != http.StatusCreated {
		t.Fatalf("activation replay = %d body=%s", replay.Code, replay.Body.String())
	}
	replayData := dataOf(t, replay)
	replayAccess, _ := replayData["access_token"].(string)
	replayRefresh, _ := replayData["refresh_token"].(string)
	replayUser, _ := replayData["user"].(map[string]any)
	if replayUser["id"] != firstUserID || replayAccess == "" || replayRefresh == "" {
		t.Fatalf("activation replay data = %+v, want user_id=%s and fresh tokens", replayData, firstUserID)
	}
	if replayRefresh == firstRefresh {
		t.Fatal("durable activation replay must re-issue a fresh refresh token instead of persisting secrets")
	}
	// Fresh re-issued access token works immediately.
	if me := getToken(t, restarted, "/api/v2/me", replayAccess); me.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/me with replayed token = %d %s", me.Code, me.Body.String())
	}

	mismatch := postJSONIdempotency(t, restarted, "/api/v2/admin/activate/local", key, `{"code":"`+code+`","username":"other","password":"secret123","nickname":"Boss","device_id":"dev-boss"}`)
	if mismatch.Code != http.StatusConflict {
		t.Fatalf("activation mismatch = %d %s", mismatch.Code, mismatch.Body.String())
	}
	var mismatchEnvelope struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(mismatch.Body.Bytes(), &mismatchEnvelope); err != nil || mismatchEnvelope.Code != "request.idempotency_mismatch" {
		t.Fatalf("activation mismatch envelope = %+v err=%v", mismatchEnvelope, err)
	}

	conn, err := store.Open(filepath.Join(dir, "zephyr.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var codeHash, requestHMAC, resultBody string
	if err := conn.QueryRow(`SELECT activation_code_hash, request_hmac, result_body FROM activation_idempotency WHERE idempotency_key = ?`, key).Scan(&codeHash, &requestHMAC, &resultBody); err != nil {
		t.Fatal(err)
	}
	persisted := strings.Join([]string{codeHash, requestHMAC, resultBody}, "\n")
	if strings.Contains(persisted, code) || strings.Contains(persisted, "secret123") || strings.Contains(persisted, firstAccess) || strings.Contains(persisted, firstRefresh) {
		t.Fatalf("activation record contains plaintext secret/token: %s", persisted)
	}
}

func TestActivationRequiresIdempotencyKey(t *testing.T) {
	app := newTestApp(t)
	code, _, err := app.EnsureActivationCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, app, "/api/v2/admin/activate/local", `{"code":"`+code+`","username":"boss","password":"secret123","device_id":"dev-1"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"request.invalid_parameters"`) || !strings.Contains(rec.Body.String(), `"Idempotency-Key"`) {
		t.Fatalf("missing activation idempotency key = %d %s", rec.Code, rec.Body.String())
	}
}
