package auth_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/labstack/echo-jwt/v5"
	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

// newErrorHandler returns a silent API error handler for tests.
func newErrorHandler() echo.HTTPErrorHandler {
	return api.NewErrorHandler(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// newJWTMiddleware matches the Protocol v2 access-token validation middleware
// mounted in internal/server/router.go.
func newJWTMiddleware(secret []byte, serverID string) echo.MiddlewareFunc {
	return echojwt.WithConfig(echojwt.Config{
		ParseTokenFunc: func(_ *echo.Context, tokenString string) (any, error) {
			claims, err := auth.ParseAccess(secret, serverID, tokenString)
			if err != nil {
				return nil, err
			}
			return &jwt.Token{Claims: claims, Valid: true}, nil
		},
		ErrorHandler: func(_ *echo.Context, err error) error {
			if errors.Is(err, jwt.ErrTokenExpired) {
				return api.NewError(api.CodeTokenExpired, http.StatusUnauthorized, "access token expired")
			}
			return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "unauthorized")
		},
	})
}

type fakeClock struct {
	mu  sync.Mutex
	now int64
}

func (c *fakeClock) get() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) set(now int64) {
	c.mu.Lock()
	c.now = now
	c.mu.Unlock()
}

type env struct {
	dbPath     string
	conn       *sql.DB
	stores     *store.Stores
	svc        *auth.AuthService
	principals *auth.PrincipalCache
	clock      *fakeClock
	secret     []byte
	serverID   string
}

func newEnv(t *testing.T) *env {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "test.db")
	conn, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		t.Fatal(err)
	}

	clock := &fakeClock{now: time.Now().UnixMilli()}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	stores := store.New(conn, idGen, clock.get)
	if err := stores.SeedAndVerify(context.Background()); err != nil {
		t.Fatal(err)
	}
	inst, err := stores.Installation.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	principals := auth.NewPrincipalCache(stores, time.Minute)
	svc := auth.NewAuthService(stores, principals, secret, 15*time.Minute, 30*24*time.Hour, clock.get)
	return &env{
		dbPath:     dbPath,
		conn:       conn,
		stores:     stores,
		svc:        svc,
		principals: principals,
		clock:      clock,
		secret:     secret,
		serverID:   inst.InstallationID,
	}
}

func (e *env) createUser(t *testing.T, username, password string, roles ...string) *db.User {
	t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u, err := e.stores.Users.CreateUser(context.Background(), username, hash, username, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range roles {
		if _, err := e.stores.Roles.Get(context.Background(), role); errors.Is(err, store.ErrNotFound) {
			if _, err := e.stores.Roles.Create(context.Background(), role, role, 100); err != nil {
				t.Fatal(err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if _, err := e.stores.Roles.InsertBinding(context.Background(), u.ID, role, "server", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// assertNoV1Headers ensures no removed Protocol v1 X-Zephyr-* response headers
// are emitted.
func assertNoV1Headers(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	for name := range rec.Header() {
		if strings.HasPrefix(strings.ToLower(name), "x-zephyr-") {
			t.Fatalf("unexpected v1 header %q in response", name)
		}
	}
}

// decodeEnvelopeData decodes a Protocol v2 disjoint SuccessEnvelope
// ({"code":"ok","data":{...}}) and returns its data object.
func decodeEnvelopeData(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	assertNoV1Headers(t, rec)
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if resp["code"] != api.CodeOK {
		t.Fatalf("envelope = %+v, want code=%q", resp, api.CodeOK)
	}
	if _, has := resp["message"]; has {
		t.Fatalf("success envelope must omit message: %+v", resp)
	}
	if _, has := resp["retryable"]; has {
		t.Fatalf("success envelope must omit retryable: %+v", resp)
	}
	if _, has := resp["details"]; has {
		t.Fatalf("success envelope must omit details: %+v", resp)
	}
	data, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("data missing from envelope: %v", resp)
	}
	return data
}

// decodeErrorEnvelope decodes a Protocol v2 disjoint ErrorEnvelope
// ({"code":"...","message":"...","retryable":bool,"details"?:...}).
func decodeErrorEnvelope(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	assertNoV1Headers(t, rec)
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode error %s: %v", rec.Body.String(), err)
	}
	if _, has := resp["data"]; has {
		t.Fatalf("error envelope must omit data: %+v", resp)
	}
	code, ok := resp["code"].(string)
	if !ok || code == "" || code == api.CodeOK {
		t.Fatalf("error envelope invalid code: %+v", resp)
	}
	msg, ok := resp["message"].(string)
	if !ok || msg == "" {
		t.Fatalf("error envelope missing message: %+v", resp)
	}
	if _, ok := resp["retryable"].(bool); !ok {
		t.Fatalf("error envelope missing boolean retryable: %+v", resp)
	}
	if details, has := resp["details"]; has && details == nil {
		t.Fatalf("error envelope must omit null details: %+v", resp)
	}
	return resp
}
