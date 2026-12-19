package auth_test

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

func TestLoginSuccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	result, err := e.svc.Login(ctx, "ALICE", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken == "" || result.RefreshToken == "" {
		t.Fatal("tokens must not be empty")
	}
	if result.AccessExpiresInMS != (15 * time.Minute).Milliseconds() {
		t.Fatalf("access_expires_in_ms = %d, want %d", result.AccessExpiresInMS, (15 * time.Minute).Milliseconds())
	}
	if result.AccessExpiresAt != result.ServerTime+result.AccessExpiresInMS {
		t.Fatalf("access_expires_at = %d, want %d", result.AccessExpiresAt, result.ServerTime+result.AccessExpiresInMS)
	}

	claims, err := auth.ParseAccess(e.secret, e.serverID, result.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != e.serverID {
		t.Fatalf("access token iss = %q, want %q", claims.Issuer, e.serverID)
	}
	if claims.UserID != u.ID || claims.Subject != strconv.FormatInt(u.ID, 10) {
		t.Fatalf("access token sub=%q user_id=%d, want %d", claims.Subject, claims.UserID, u.ID)
	}

	sess, err := e.stores.Sessions.GetByTokenHash(ctx, sha256Hex(result.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if sess.DeviceID != "dev-1" {
		t.Fatalf("session device = %q, want dev-1", sess.DeviceID)
	}
	if claims.LoginSessionID != sess.ID || claims.SID != strconv.FormatInt(sess.ID, 10) {
		t.Fatalf("access token sid=%q (%d), want %d", claims.SID, claims.LoginSessionID, sess.ID)
	}
}

func TestLoginWrongPassword(t *testing.T) {
	e := newEnv(t)
	e.createUser(t, "alice", "secret123", "member")
	_, err := e.svc.Login(context.Background(), "alice", "wrong", "dev-1")
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("want ErrInvalidCredentials, got %v", err)
	}
}

func TestLoginUnknownUser(t *testing.T) {
	e := newEnv(t)
	_, err := e.svc.Login(context.Background(), "nobody", "secret123", "dev-1")
	if !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("want ErrInvalidCredentials, got %v", err)
	}
}

func TestLoginBannedUser(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	if err := e.stores.Users.Ban(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	_, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if !errors.Is(err, auth.ErrUserBanned) {
		t.Fatalf("want ErrUserBanned, got %v", err)
	}
}

func TestRefreshRotates(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	firstRefresh := login.RefreshToken
	initialClaims, err := auth.ParseAccess(e.secret, e.serverID, login.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	pair, err := e.svc.Refresh(ctx, firstRefresh, "refresh-rotate-key-01")
	if err != nil {
		t.Fatal(err)
	}
	if pair.RefreshToken == firstRefresh {
		t.Fatal("refresh token must rotate")
	}
	if pair.AccessExpiresInMS != (15*time.Minute).Milliseconds() || pair.AccessExpiresAt != pair.ServerTime+pair.AccessExpiresInMS {
		t.Fatalf("invalid refresh timing fields: %+v", pair)
	}
	refreshedClaims, err := auth.ParseAccess(e.secret, e.serverID, pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if refreshedClaims.LoginSessionID != initialClaims.LoginSessionID {
		t.Fatalf("refresh access sid = %d, want %d", refreshedClaims.LoginSessionID, initialClaims.LoginSessionID)
	}

	// Protocol v2 crash-safe grace: retrying firstRefresh with the exact same
	// Idempotency-Key within 30s mints a fresh token pair for the same session.
	replayed, err := e.svc.Refresh(ctx, firstRefresh, "refresh-rotate-key-01")
	if err != nil {
		t.Fatalf("grace replay failed: %v", err)
	}
	if replayed.RefreshToken == firstRefresh || replayed.RefreshToken == pair.RefreshToken {
		t.Fatalf("grace replay must mint a fresh refresh token")
	}
	replayedClaims, err := auth.ParseAccess(e.secret, e.serverID, replayed.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if replayedClaims.LoginSessionID != initialClaims.LoginSessionID {
		t.Fatalf("grace replay access sid = %d, want %d", replayedClaims.LoginSessionID, initialClaims.LoginSessionID)
	}

	// The freshly minted token rotates again normally.
	nextPair, err := e.svc.Refresh(ctx, replayed.RefreshToken, "refresh-rotate-key-02")
	if err != nil {
		t.Fatalf("newest refresh token must work: %v", err)
	}

	// Presenting the previous rotated token with a different key is reuse: revokes session.
	if _, err := e.svc.Refresh(ctx, replayed.RefreshToken, "refresh-rotate-key-03"); !errors.Is(err, auth.ErrRefreshReused) {
		t.Fatalf("replayed previous token err = %v, want ErrRefreshReused", err)
	}
	if _, err := e.svc.Refresh(ctx, nextPair.RefreshToken, "refresh-rotate-key-04"); !errors.Is(err, auth.ErrInvalidRefresh) {
		t.Fatalf("active token after reuse revocation err = %v, want ErrInvalidRefresh", err)
	}
}

func TestCrashSafeSQLiteRefreshGraceSurvivesFreshAuthService(t *testing.T) {
	newRestartedService := func(t *testing.T, dbPath string, secret []byte, clock *fakeClock) (*store.Stores, *auth.AuthService) {
		t.Helper()
		conn, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		idGen, err := snowflake.New()
		if err != nil {
			t.Fatal(err)
		}
		stores := store.New(conn, idGen, clock.get)
		principals := auth.NewPrincipalCache(stores, time.Minute)
		svc := auth.NewAuthService(stores, principals, secret, 15*time.Minute, 30*24*time.Hour, clock.get)
		return stores, svc
	}

	t.Run("same key within grace succeeds across restart", func(t *testing.T) {
		e := newEnv(t)
		ctx := context.Background()
		u := e.createUser(t, "alice", "secret123", "member")

		login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
		if err != nil {
			t.Fatal(err)
		}
		origClaims, err := auth.ParseAccess(e.secret, e.serverID, login.AccessToken)
		if err != nil {
			t.Fatal(err)
		}

		const idemKey = "grace-restart-key-0001"
		rotatedAt := e.clock.get()
		pair1, err := e.svc.Refresh(ctx, login.RefreshToken, idemKey)
		if err != nil {
			t.Fatal(err)
		}

		// Verify SQLite persisted prev_token_hash and grace window metadata.
		sess, err := e.stores.Sessions.GetByTokenHash(ctx, sha256Hex(pair1.RefreshToken))
		if err != nil {
			t.Fatal(err)
		}
		if !sess.PrevTokenHash.Valid || sess.PrevTokenHash.String != sha256Hex(login.RefreshToken) {
			t.Fatalf("prev_token_hash = %+v, want hash of original refresh token", sess.PrevTokenHash)
		}
		if !sess.GraceIdempotencyKey.Valid || sess.GraceIdempotencyKey.String != idemKey {
			t.Fatalf("grace_idempotency_key = %+v, want %q", sess.GraceIdempotencyKey, idemKey)
		}
		if !sess.GraceExpiresAt.Valid || sess.GraceExpiresAt.Int64 != rotatedAt+(30*time.Second).Milliseconds() {
			t.Fatalf("grace_expires_at = %+v, want %d", sess.GraceExpiresAt, rotatedAt+(30*time.Second).Milliseconds())
		}

		// Simulate server restart: fresh SQLite handle, fresh PrincipalCache, fresh AuthService.
		restartedStores, restartedSvc := newRestartedService(t, e.dbPath, e.secret, e.clock)
		e.clock.set(rotatedAt + (10 * time.Second).Milliseconds())

		pair2, err := restartedSvc.Refresh(ctx, login.RefreshToken, idemKey)
		if err != nil {
			t.Fatalf("grace replay on fresh AuthService failed: %v", err)
		}
		if pair2.RefreshToken == login.RefreshToken || pair2.RefreshToken == pair1.RefreshToken {
			t.Fatal("grace replay must mint a fresh refresh token")
		}
		claims2, err := auth.ParseAccess(e.secret, e.serverID, pair2.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if claims2.LoginSessionID != origClaims.LoginSessionID || claims2.UserID != u.ID {
			t.Fatalf("grace replay claims = %+v, want uid=%d sid=%d", claims2, u.ID, origClaims.LoginSessionID)
		}

		// A second retry within the 30s grace window still works because prev_token_hash and grace fields remain intact.
		e.clock.set(rotatedAt + (20 * time.Second).Milliseconds())
		pair3, err := restartedSvc.Refresh(ctx, login.RefreshToken, idemKey)
		if err != nil {
			t.Fatalf("second grace replay failed: %v", err)
		}
		if pair3.RefreshToken == pair2.RefreshToken {
			t.Fatal("second grace replay must mint a fresh refresh token")
		}

		// Continuing forward with the latest minted refresh token succeeds.
		if _, err := restartedSvc.Refresh(ctx, pair3.RefreshToken, "grace-restart-key-0002"); err != nil {
			t.Fatalf("forward rotation after grace replay failed: %v", err)
		}
		sessions, err := restartedStores.Sessions.ListByUser(ctx, u.ID)
		if err != nil || len(sessions) != 1 {
			t.Fatalf("sessions = %d err=%v, want 1", len(sessions), err)
		}
	})

	t.Run("different idempotency key triggers ErrRefreshReused and revokes session", func(t *testing.T) {
		e := newEnv(t)
		ctx := context.Background()
		u := e.createUser(t, "alice", "secret123", "member")

		login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
		if err != nil {
			t.Fatal(err)
		}
		pair1, err := e.svc.Refresh(ctx, login.RefreshToken, "grace-mismatch-key-001")
		if err != nil {
			t.Fatal(err)
		}

		restartedStores, restartedSvc := newRestartedService(t, e.dbPath, e.secret, e.clock)
		var disconnects atomic.Int32
		restartedSvc.SetConnectionRevoker(&loginDisconnectSpy{count: &disconnects})

		if _, err := restartedSvc.Refresh(ctx, login.RefreshToken, "grace-mismatch-key-002"); !errors.Is(err, auth.ErrRefreshReused) {
			t.Fatalf("replay with different key = %v, want ErrRefreshReused", err)
		}
		if disconnects.Load() != 1 {
			t.Fatalf("disconnect count = %d, want 1", disconnects.Load())
		}
		sessions, err := restartedStores.Sessions.ListByUser(ctx, u.ID)
		if err != nil || len(sessions) != 0 {
			t.Fatalf("sessions after reuse = %d err=%v, want 0", len(sessions), err)
		}
		if _, err := restartedSvc.Refresh(ctx, pair1.RefreshToken, "grace-mismatch-key-003"); !errors.Is(err, auth.ErrInvalidRefresh) {
			t.Fatalf("revoked rotated token = %v, want ErrInvalidRefresh", err)
		}
	})

	t.Run("same idempotency key after grace expiry triggers ErrRefreshReused and revokes session", func(t *testing.T) {
		e := newEnv(t)
		ctx := context.Background()
		u := e.createUser(t, "alice", "secret123", "member")

		login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
		if err != nil {
			t.Fatal(err)
		}
		const idemKey = "grace-expired-key-0001"
		rotatedAt := e.clock.get()
		pair1, err := e.svc.Refresh(ctx, login.RefreshToken, idemKey)
		if err != nil {
			t.Fatal(err)
		}

		restartedStores, restartedSvc := newRestartedService(t, e.dbPath, e.secret, e.clock)
		var disconnects atomic.Int32
		restartedSvc.SetConnectionRevoker(&loginDisconnectSpy{count: &disconnects})

		// Advance clock to the exact grace expiry boundary (grace_expires_at <= now).
		e.clock.set(rotatedAt + (30 * time.Second).Milliseconds())

		if _, err := restartedSvc.Refresh(ctx, login.RefreshToken, idemKey); !errors.Is(err, auth.ErrRefreshReused) {
			t.Fatalf("replay after grace expiry = %v, want ErrRefreshReused", err)
		}
		if disconnects.Load() != 1 {
			t.Fatalf("disconnect count = %d, want 1", disconnects.Load())
		}
		sessions, err := restartedStores.Sessions.ListByUser(ctx, u.ID)
		if err != nil || len(sessions) != 0 {
			t.Fatalf("sessions after expired grace reuse = %d err=%v, want 0", len(sessions), err)
		}
		if _, err := restartedSvc.Refresh(ctx, pair1.RefreshToken, "grace-expired-key-0002"); !errors.Is(err, auth.ErrInvalidRefresh) {
			t.Fatalf("revoked rotated token = %v, want ErrInvalidRefresh", err)
		}
	})
}

func TestSessionStoreRotateGraceContract(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	now := e.clock.get()
	sess, err := e.stores.Sessions.Upsert(ctx, u.ID, "dev-1", sha256Hex("tok-0"), now+time.Hour.Milliseconds())
	if err != nil {
		t.Fatal(err)
	}

	graceExp := now + (30 * time.Second).Milliseconds()
	rot1, err := e.stores.Sessions.Rotate(ctx, sha256Hex("tok-0"), sha256Hex("tok-1"), "store-grace-key-0001", graceExp, now+time.Hour.Milliseconds(), now)
	if err != nil {
		t.Fatal(err)
	}
	if rot1.ID != sess.ID || rot1.TokenHash != sha256Hex("tok-1") {
		t.Fatalf("rot1 = %+v", rot1)
	}

	// Matching grace key before graceExp updates token_hash while keeping prev_token_hash.
	rot2, err := e.stores.Sessions.Rotate(ctx, sha256Hex("tok-0"), sha256Hex("tok-2"), "store-grace-key-0001", graceExp, now+time.Hour.Milliseconds(), now+(15*time.Second).Milliseconds())
	if err != nil {
		t.Fatalf("grace rotate = %v", err)
	}
	if rot2.ID != sess.ID || rot2.TokenHash != sha256Hex("tok-2") || rot2.PrevTokenHash.String != sha256Hex("tok-0") {
		t.Fatalf("rot2 = %+v", rot2)
	}

	// Past graceExp with same key deletes session and returns ErrSessionReused.
	if _, err := e.stores.Sessions.Rotate(ctx, sha256Hex("tok-0"), sha256Hex("tok-3"), "store-grace-key-0001", graceExp, now+time.Hour.Milliseconds(), graceExp); !errors.Is(err, store.ErrSessionReused) {
		t.Fatalf("post-grace rotate = %v, want store.ErrSessionReused", err)
	}
}

func TestRefreshReuseRevokesSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Refresh(ctx, login.RefreshToken, "refresh-reuse-key-001"); err != nil {
		t.Fatal(err)
	}
	// Reusing the pre-rotation token with a different Idempotency-Key triggers reuse detection.
	if _, err := e.svc.Refresh(ctx, login.RefreshToken, "refresh-reuse-key-002"); !errors.Is(err, auth.ErrRefreshReused) {
		t.Fatalf("want ErrRefreshReused on reuse, got %v", err)
	}
	sessions, err := e.stores.Sessions.ListByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("session should be revoked, got %d", len(sessions))
	}
}

func TestReloginClearsPrevTokenHash(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	first, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Refresh(ctx, first.RefreshToken, "refresh-relogin-key-1"); err != nil {
		t.Fatal(err)
	}
	// Same device logs in again -> prev_token_hash must be cleared so a late
	// in-flight request carrying first.RefreshToken cannot revoke the new session.
	relogin, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Refresh(ctx, first.RefreshToken, "refresh-relogin-key-2"); !errors.Is(err, auth.ErrInvalidRefresh) {
		t.Fatalf("stale pre-relogin token err = %v, want ErrInvalidRefresh (not reuse)", err)
	}
	sessions, err := e.stores.Sessions.ListByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("new relogin session must stay alive, got %d sessions", len(sessions))
	}
	if _, err := e.svc.Refresh(ctx, relogin.RefreshToken, "refresh-relogin-key-3"); err != nil {
		t.Fatalf("relogin refresh token must still work: %v", err)
	}
}

func TestLogoutIsIdempotent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Logout(ctx, login.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Logout(ctx, login.RefreshToken); err != nil {
		t.Fatalf("second logout must be a no-op, got %v", err)
	}
	sessions, err := e.stores.Sessions.ListByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("session should be gone, got %d", len(sessions))
	}
	if _, err := e.stores.Sessions.GetByTokenHash(ctx, sha256Hex(login.RefreshToken)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestChangePasswordRevokesAllTokens(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}

	hash, err := auth.HashPassword("newsecret")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ChangePassword(ctx, u.ID, hash); err != nil {
		t.Fatal(err)
	}

	// Old refresh token is dead.
	if _, err := e.svc.Refresh(ctx, login.RefreshToken, "refresh-pw-change-001"); !errors.Is(err, auth.ErrInvalidRefresh) {
		t.Fatalf("old refresh must be rejected, got %v", err)
	}
	// Old password is dead, new password works.
	if _, err := e.svc.Login(ctx, "alice", "secret123", "dev-1"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("old password must be rejected, got %v", err)
	}
	if _, err := e.svc.Login(ctx, "alice", "newsecret", "dev-1"); err != nil {
		t.Fatalf("new password must work: %v", err)
	}
}

func TestRefreshRejectsExpiredSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}

	// Advance past the 30-day refresh lifetime.
	e.clock.set(e.clock.get() + (30*24*time.Hour + time.Minute).Milliseconds())
	if _, err := e.svc.Refresh(ctx, login.RefreshToken, "refresh-expired-00001"); !errors.Is(err, auth.ErrInvalidRefresh) {
		t.Fatalf("expired refresh must be rejected, got %v", err)
	}
}

func TestRefreshRejectsBannedUser(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")

	login, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.stores.Users.Ban(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	e.principals.Invalidate(u.ID)

	if _, err := e.svc.Refresh(ctx, login.RefreshToken, "refresh-banned-000001"); !errors.Is(err, auth.ErrUserBanned) {
		t.Fatalf("banned user refresh must return ErrUserBanned, got %v", err)
	}
	sessions, err := e.stores.Sessions.ListByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("session should be revoked, got %d", len(sessions))
	}
}

func TestResetMissingUserDoesNotRevokeOtherSessions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	if _, err := e.svc.Login(ctx, "alice", "secret123", "dev-1"); err != nil {
		t.Fatal(err)
	}
	admin := e.createUser(t, "admin", "secret123", "admin")
	if err := e.svc.ResetPassword(ctx, admin.ID, 999999, "newsecret"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ResetPassword missing user = %v, want ErrNotFound", err)
	}
	sessions, err := e.stores.Sessions.ListByUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Fatalf("unrelated sessions after failed reset = %d, want 1", len(sessions))
	}
}
