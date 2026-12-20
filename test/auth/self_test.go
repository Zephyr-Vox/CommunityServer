package auth_test

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/validation"
)

func newMeSelfEcho(t *testing.T, e *env, svc *auth.UserService) *echo.Echo {
	t.Helper()
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.Use(newJWTMiddleware(e.secret, e.serverID))
	app.Use(rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)))
	app.GET("/api/v2/me", auth.MeHandler(e.stores.Users))
	app.PATCH("/api/v2/me", auth.MeProfileHandler(svc))
	app.POST("/api/v2/me/password", auth.MePasswordHandler(e.svc))
	app.GET("/api/v2/servers", auth.ServersHandler(func(context.Context) (auth.ServerProfileInfo, error) {
		return auth.ServerProfileInfo{ID: e.serverID, Name: "ZephyrVox"}, nil
	}, svc))
	return app
}

func TestMeGetAndServersHandlers(t *testing.T) {
	e := newEnv(t)
	svc := newUserService(t, e)
	app := newMeSelfEcho(t, e, svc)
	u := e.createUser(t, "alice", "secret123", "member")
	avatar := strconv.FormatInt(u.ID, 10) + "-0123456789abcdef.jpg"
	avatarHash := strings.Repeat("b", 64)
	if _, err := e.stores.Users.SetAvatar(context.Background(), u.ID, &avatar, &avatarHash); err != nil {
		t.Fatal(err)
	}
	token := loginToken(t, e, "alice", "secret123")

	rec := requestMethodWithToken(t, app, http.MethodGet, "/api/v2/me", token, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/me status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := decodeEnvelopeData(t, rec)
	if data["id"] != strconv.FormatInt(u.ID, 10) || data["auth_source"] != "local" || data["username"] != "alice" || data["avatar"] != avatar || data["avatar_hash"] != avatarHash {
		t.Fatalf("GET /api/v2/me data = %+v", data)
	}

	srvRec := requestMethodWithToken(t, app, http.MethodGet, "/api/v2/servers", token, "")
	if srvRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/servers status = %d, body = %s", srvRec.Code, srvRec.Body.String())
	}
	srvData := decodeEnvelopeData(t, srvRec)
	items, ok := srvData["items"].([]any)
	if !ok || len(items) != 1 || srvData["next_cursor"] != nil || srvData["total"] != float64(1) {
		t.Fatalf("GET /api/v2/servers data = %+v", srvData)
	}
	first, _ := items[0].(map[string]any)
	if first["id"] != e.serverID {
		t.Fatalf("server summary = %+v, want id=%q", first, e.serverID)
	}
}

func TestMeProfileHandler(t *testing.T) {
	e := newEnv(t)
	svc := newUserService(t, e)
	app := newMeSelfEcho(t, e, svc)
	e.createUser(t, "alice", "secret123", "member")
	token := loginToken(t, e, "alice", "secret123")

	rec := requestMethodWithToken(t, app, http.MethodPatch, "/api/v2/me", token,
		`{"nickname":"Ali"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := decodeEnvelopeData(t, rec)
	avatarHash, hasAvatarHash := data["avatar_hash"]
	if data["nickname"] != "Ali" || data["avatar"] != nil || !hasAvatarHash || avatarHash != nil {
		t.Fatalf("data = %v, want updated nickname with null avatar and avatar_hash", data)
	}
}

func TestMePasswordHandlerWrongCurrentPassword(t *testing.T) {
	e := newEnv(t)
	svc := newUserService(t, e)
	app := newMeSelfEcho(t, e, svc)
	e.createUser(t, "alice", "secret123", "member")
	token := loginToken(t, e, "alice", "secret123")

	rec := requestMethodWithToken(t, app, http.MethodPost, "/api/v2/me/password", token,
		`{"current_password":"wrong123","new_password":"newsecret123"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeInvalidPassword || errEnv["retryable"] != false {
		t.Fatalf("error envelope = %+v, want %s", errEnv, api.CodeInvalidPassword)
	}
}

func TestMePasswordHandlerSuccessRevokesTokens(t *testing.T) {
	e := newEnv(t)
	svc := newUserService(t, e)
	app := newMeSelfEcho(t, e, svc)
	e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(context.Background(), "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	token := login.AccessToken

	rec := requestMethodWithToken(t, app, http.MethodPost, "/api/v2/me/password", token,
		`{"current_password":"secret123","new_password":"newsecret123"}`)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	assertNoV1Headers(t, rec)

	if rec := getWithToken(t, newProtectedEcho(e), token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old access status = %d, want 401", rec.Code)
	}
	if _, err := e.svc.Refresh(context.Background(), login.RefreshToken, "refresh-key-pw-00001"); err == nil {
		t.Fatal("old refresh token must be revoked")
	}
	if _, err := e.svc.Login(context.Background(), "alice", "newsecret123", "dev-1"); err != nil {
		t.Fatalf("login with new password failed: %v", err)
	}
}

func TestMePasswordHandlerDeletedUser(t *testing.T) {
	e := newEnv(t)
	svc := newUserService(t, e)
	app := newMeSelfEcho(t, e, svc)
	u := e.createUser(t, "alice", "secret123", "member")
	token := loginToken(t, e, "alice", "secret123")
	if _, err := e.principals.Get(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	_, err := e.conn.Exec(`CREATE TRIGGER delete_user_before_password_update
		BEFORE UPDATE OF password_hash ON local_credentials
		BEGIN
			DELETE FROM users WHERE id = OLD.user_id;
		END`)
	if err != nil {
		t.Fatal(err)
	}

	rec := requestMethodWithToken(t, app, http.MethodPost, "/api/v2/me/password", token,
		`{"current_password":"secret123","new_password":"newsecret123"}`)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401, body = %s", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeUnauthorized {
		t.Fatalf("code = %v, want %s", errEnv["code"], api.CodeUnauthorized)
	}
}
