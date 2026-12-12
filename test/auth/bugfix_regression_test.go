package auth_test

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"zephyr.vox/server/ce/internal/auth"
)

// TestBanRevokesSessionsAndInvalidatesPreBanTokensAfterUnban proves that Ban
// bumps auth_version and deletes all refresh sessions so pre-ban access and
// refresh tokens cannot be resurrected by a later Unban.
func TestBanRevokesSessionsAndInvalidatesPreBanTokensAfterUnban(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.createUser(t, "admin", "secret123", "admin")
	alice := e.createUser(t, "alice", "secret123", "member")

	loginRes, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	users := newUserService(t, e)

	if err := users.Ban(ctx, admin.ID, alice.ID); err != nil {
		t.Fatalf("Ban = %v", err)
	}
	if err := users.Unban(ctx, admin.ID, alice.ID); err != nil {
		t.Fatalf("Unban = %v", err)
	}

	// Pre-ban refresh token must no longer work after Unban.
	if _, err := e.svc.Refresh(ctx, loginRes.RefreshToken, "refresh-key-ban-0001"); !errors.Is(err, auth.ErrInvalidRefresh) {
		t.Fatalf("pre-ban Refresh after Unban = %v, want ErrInvalidRefresh", err)
	}

	// Pre-ban access token must be rejected after Unban because Ban bumped auth_version.
	rec := getWithToken(t, newProtectedEcho(e), loginRes.AccessToken)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("pre-ban access token after Unban status = %d, want 401", rec.Code)
	}
}

// TestLogoutWithStaleRotatedTokenDoesNotDisconnectLiveSession proves that
// logging out with a refresh token that has already been rotated by Refresh
// returns nil as a no-op without tearing down the live rotated login session.
func TestLogoutWithStaleRotatedTokenDoesNotDisconnectLiveSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_ = e.createUser(t, "alice", "secret123", "member")

	var disconnects atomic.Int32
	e.svc.SetConnectionRevoker(&loginDisconnectSpy{count: &disconnects})

	first, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := e.svc.Refresh(ctx, first.RefreshToken, "refresh-key-rot-0001")
	if err != nil {
		t.Fatal(err)
	}
	if rotated.RefreshToken == first.RefreshToken {
		t.Fatal("Refresh did not rotate token")
	}

	if err := e.svc.Logout(ctx, first.RefreshToken); err != nil {
		t.Fatalf("Logout with stale rotated token = %v", err)
	}
	if got := disconnects.Load(); got != 0 {
		t.Fatalf("Logout with stale rotated token disconnected %d live sessions, want 0", got)
	}

	// Logout with the active rotated token must still disconnect the session.
	if err := e.svc.Logout(ctx, rotated.RefreshToken); err != nil {
		t.Fatalf("Logout with active token = %v", err)
	}
	if got := disconnects.Load(); got != 1 {
		t.Fatalf("Logout with active token disconnected %d sessions, want 1", got)
	}
}

type loginDisconnectSpy struct {
	count *atomic.Int32
}

func (s *loginDisconnectSpy) DisconnectLoginSession(int64, int64, string) { s.count.Add(1) }
func (s *loginDisconnectSpy) DisconnectUser(int64, string)                {}
