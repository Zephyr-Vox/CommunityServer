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
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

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
	conn       *sql.DB
	stores     *store.Stores
	svc        *auth.AuthService
	principals *auth.PrincipalCache
	clock      *fakeClock
	secret     []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()

	conn, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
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

	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	principals := auth.NewPrincipalCache(stores, time.Minute)
	svc := auth.NewAuthService(stores, principals, secret, 15*time.Minute, 30*24*time.Hour, clock.get)
	return &env{
		conn:       conn,
		stores:     stores,
		svc:        svc,
		principals: principals,
		clock:      clock,
		secret:     secret,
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

// decodeEnvelopeData decodes a success envelope and returns its data object,
// failing the test if code is not 0 or message is not empty.
func decodeEnvelopeData(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	if resp["code"] != api.CodeOK || resp["message"] != "" {
		t.Fatalf("envelope = %+v, want code=ok message=\"\"", resp)
	}
	data, ok := resp["data"].(map[string]any)
	if !ok {
		t.Fatalf("data missing from envelope: %v", resp)
	}
	return data
}
