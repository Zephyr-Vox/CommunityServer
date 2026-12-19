package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"zephyr.vox/server/ce/internal/auth"
)

func TestConnectionAuthenticatorReservesVerifiedSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(ctx, "alice", "secret123", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ParseAccess(e.secret, e.serverID, login.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	reserved := false
	got, err := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get).Authenticate(ctx, login.AccessToken, func(identity auth.ConnectionAuth) error {
		reserved = true
		if identity.UserID != u.ID || identity.LoginSessionID != claims.LoginSessionID {
			t.Fatalf("reservation identity = %+v, want user %d session %d", identity, u.ID, claims.LoginSessionID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !reserved {
		t.Fatal("reservation callback was not called")
	}
	if got.UserID != u.ID || got.LoginSessionID != claims.LoginSessionID {
		t.Fatalf("Authenticate = %+v, want user %d session %d", got, u.ID, claims.LoginSessionID)
	}
	if got.AccessExpiresAt != claims.ExpiresAt.Time.UnixMilli() {
		t.Fatalf("access expiry = %d, want %d", got.AccessExpiresAt, claims.ExpiresAt.Time.UnixMilli())
	}
}

func TestConnectionAuthenticatorRejectsStrictExpiryAndWrongIssuer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(ctx, "alice", "secret123", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ParseAccess(e.secret, e.serverID, login.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	authenticator := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get)

	// Wrong issuer is rejected immediately.
	wrongIssToken, err := auth.SignAccess(e.secret, "00000000000000000000000000000000", u.ID, u.AuthVersion, claims.LoginSessionID, time.Hour, time.UnixMilli(e.clock.get()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authenticator.Authenticate(ctx, wrongIssToken, func(auth.ConnectionAuth) error { return nil }); err == nil {
		t.Fatal("Authenticate must reject token with wrong issuer")
	}

	// Strict expiry: advancing clock to exact exp (zero leeway) rejects with jwt.ErrTokenExpired.
	e.clock.set(claims.ExpiresAt.Time.UnixMilli())
	if _, err := authenticator.Authenticate(ctx, login.AccessToken, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, jwt.ErrTokenExpired) {
		t.Fatalf("Authenticate at exact exp = %v, want jwt.ErrTokenExpired", err)
	}
}

func TestConnectionAuthenticatorRejectsDeletedOrExpiredSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(ctx, "alice", "secret123", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	session, err := e.stores.Sessions.GetByTokenHash(ctx, sha256Hex(login.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	authenticator := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get)
	if err := e.stores.Sessions.Delete(ctx, session.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := authenticator.Authenticate(ctx, login.AccessToken, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, auth.ErrLoginSessionInvalid) {
		t.Fatalf("deleted session authentication = %v, want ErrLoginSessionInvalid", err)
	}

	// Create a session expiring before the access token so ParseAccessStrict passes
	// while the login session expiry check triggers ErrLoginSessionInvalid.
	shortExpiry := e.clock.get() + (5 * time.Minute).Milliseconds()
	shortSession, err := e.stores.Sessions.Upsert(ctx, u.ID, "laptop", sha256Hex("short-refresh"), shortExpiry)
	if err != nil {
		t.Fatal(err)
	}
	e.principals.Invalidate(u.ID)
	longAccess, err := auth.SignAccess(e.secret, e.serverID, u.ID, u.AuthVersion, shortSession.ID, time.Hour, time.UnixMilli(e.clock.get()))
	if err != nil {
		t.Fatal(err)
	}
	e.clock.set(shortSession.ExpiresAt)
	if _, err := authenticator.Authenticate(ctx, longAccess, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, auth.ErrLoginSessionInvalid) {
		t.Fatalf("expired session authentication = %v, want ErrLoginSessionInvalid", err)
	}
}

func TestConnectionAuthenticatorRejectsMismatchedSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	alice := e.createUser(t, "alice", "secret123", "member")
	bob := e.createUser(t, "bob", "secret123", "member")
	session, err := e.stores.Sessions.Upsert(ctx, bob.ID, "desktop", "token-hash", e.clock.get()+time.Hour.Milliseconds())
	if err != nil {
		t.Fatal(err)
	}
	token, err := auth.SignAccess(e.secret, e.serverID, alice.ID, alice.AuthVersion, session.ID, time.Hour, time.UnixMilli(e.clock.get()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get).Authenticate(ctx, token, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, auth.ErrLoginSessionInvalid) {
		t.Fatalf("mismatched session authentication = %v, want ErrLoginSessionInvalid", err)
	}
}

func TestConnectionAuthenticatorRejectsRevokedAndBannedUsers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(ctx, "alice", "secret123", "desktop")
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
	authenticator := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get)
	if _, err := authenticator.Authenticate(ctx, login.AccessToken, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, auth.ErrTokenRevoked) {
		t.Fatalf("revoked token authentication = %v, want ErrTokenRevoked", err)
	}

	login, err = e.svc.Login(ctx, "alice", "newsecret", "desktop")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.stores.Users.Ban(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	e.principals.Invalidate(u.ID)
	if _, err := authenticator.Authenticate(ctx, login.AccessToken, func(auth.ConnectionAuth) error { return nil }); !errors.Is(err, auth.ErrUserBanned) {
		t.Fatalf("banned user authentication = %v, want ErrUserBanned", err)
	}
}

func TestConnectionAuthenticatorKeepsBarrierThroughReservation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.createUser(t, "alice", "secret123", "member")
	login, err := e.svc.Login(ctx, "alice", "secret123", "desktop")
	if err != nil {
		t.Fatal(err)
	}

	reserved := make(chan struct{})
	release := make(chan struct{})
	authenticated := make(chan error, 1)
	go func() {
		_, err := auth.NewConnectionAuthenticator(e.secret, e.serverID, e.principals, e.stores.Sessions, e.clock.get).Authenticate(ctx, login.AccessToken, func(auth.ConnectionAuth) error {
			close(reserved)
			<-release
			return nil
		})
		authenticated <- err
	}()
	<-reserved

	writerAcquired := make(chan struct{})
	go func() {
		unlock := e.principals.LockMutation(u.ID)
		close(writerAcquired)
		unlock()
	}()
	select {
	case <-writerAcquired:
		t.Fatal("mutation lock acquired while connection reservation still held its read barrier")
	default:
	}

	close(release)
	select {
	case err := <-authenticated:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("connection authentication did not return")
	}
	select {
	case <-writerAcquired:
	case <-time.After(time.Second):
		t.Fatal("mutation lock did not acquire after reservation completed")
	}
}
