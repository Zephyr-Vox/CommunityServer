package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
)

func newProtectedEcho(e *env) *echo.Echo {
	app := echo.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.Use(newJWTMiddleware(e.secret, e.serverID))
	app.Use(rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)))
	app.GET("/", func(c *echo.Context) error {
		p, err := rbacecho.PrincipalOf(c)
		if err != nil {
			return err
		}
		return c.String(http.StatusOK, strconv.FormatInt(p.UserID, 10))
	})
	return app
}

func getWithToken(t *testing.T, app *echo.Echo, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if token != "" {
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func issueTestAccessToken(t *testing.T, e *env, userID, authVersion int64) string {
	t.Helper()
	sess, err := e.stores.Sessions.Upsert(context.Background(), userID, "test-dev", "tokhash-"+strconv.FormatInt(userID, 10), e.clock.get()+time.Hour.Milliseconds())
	if err != nil {
		t.Fatal(err)
	}
	e.principals.Invalidate(userID)
	token, err := auth.SignAccess(e.secret, e.serverID, userID, authVersion, sess.ID, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestResolverAuthenticatesValidToken(t *testing.T) {
	e := newEnv(t)
	u := e.createUser(t, "alice", "secret123", "member", "moderator")

	token := issueTestAccessToken(t, e, u.ID, 0)
	rec := getWithToken(t, newProtectedEcho(e), token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if rec.Body.String() != strconv.FormatInt(u.ID, 10) {
		t.Fatalf("body = %q, want uid", rec.Body.String())
	}
}

func TestResolverRejectsBannedUser(t *testing.T) {
	e := newEnv(t)
	u := e.createUser(t, "alice", "secret123", "member")
	if err := e.stores.Users.Ban(context.Background(), u.ID); err != nil {
		t.Fatal(err)
	}
	e.principals.Invalidate(u.ID)

	token := issueTestAccessToken(t, e, u.ID, 0)
	rec := getWithToken(t, newProtectedEcho(e), token)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeAccountBanned || errEnv["retryable"] != false {
		t.Fatalf("banned error envelope = %+v, want %s", errEnv, api.CodeAccountBanned)
	}
}

func TestResolverRejectsInvalidToken(t *testing.T) {
	e := newEnv(t)
	rec := getWithToken(t, newProtectedEcho(e), "garbage")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeUnauthorized {
		t.Fatalf("invalid token error = %+v, want %s", errEnv, api.CodeUnauthorized)
	}
}

func TestResolverRejectsWrongIssuer(t *testing.T) {
	e := newEnv(t)
	u := e.createUser(t, "alice", "secret123", "member")
	sess, err := e.stores.Sessions.Upsert(context.Background(), u.ID, "test-dev", "tokhash-wrong-iss", e.clock.get()+time.Hour.Milliseconds())
	if err != nil {
		t.Fatal(err)
	}
	wrongIss := "00000000000000000000000000000000"
	if wrongIss == e.serverID {
		wrongIss = "ffffffffffffffffffffffffffffffff"
	}
	token, err := auth.SignAccess(e.secret, wrongIss, u.ID, 0, sess.ID, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	rec := getWithToken(t, newProtectedEcho(e), token)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong issuer status = %d, want 401, body = %s", rec.Code, rec.Body.String())
	}
	errEnv := decodeErrorEnvelope(t, rec)
	if errEnv["code"] != api.CodeUnauthorized {
		t.Fatalf("wrong issuer error = %+v, want %s", errEnv, api.CodeUnauthorized)
	}
}

func TestResolverRejectsRevokedToken(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	token := issueTestAccessToken(t, e, u.ID, 0)
	if rec := getWithToken(t, newProtectedEcho(e), token); rec.Code != http.StatusOK {
		t.Fatalf("baseline status = %d, want 200", rec.Code)
	}

	hash, err := auth.HashPassword("newsecret")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(ctx, u.ID, hash); err != nil {
		t.Fatal(err)
	}

	// The token issued at auth_version 0 is now rejected.
	if rec := getWithToken(t, newProtectedEcho(e), token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d, want 401", rec.Code)
	}

	// A token issued after the change works.
	login, err := e.svc.Login(ctx, "alice", "newsecret", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if rec := getWithToken(t, newProtectedEcho(e), login.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("fresh token status = %d, want 200", rec.Code)
	}
}

func TestResolverRolePropagation(t *testing.T) {
	e := newEnv(t)
	u := e.createUser(t, "alice", "secret123", "member")
	token := issueTestAccessToken(t, e, u.ID, 0)

	var gotBindings []string
	app := echo.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.Use(newJWTMiddleware(e.secret, e.serverID))
	app.Use(rbacecho.AuthN(auth.NewPrincipalResolver(e.principals, e.serverID)))
	app.GET("/", func(c *echo.Context) error {
		p, _ := rbacecho.PrincipalOf(c)
		for _, binding := range p.Bindings {
			gotBindings = append(gotBindings, binding.RoleKey)
		}
		return c.NoContent(http.StatusOK)
	})
	rec := getWithToken(t, app, token)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if len(gotBindings) != 1 || gotBindings[0] != "member" {
		t.Fatalf("bindings = %v, want [member]", gotBindings)
	}
}
