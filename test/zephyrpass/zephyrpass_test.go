package zephyrpass_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	stdimg "image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
	"zephyr.vox/server/ce/internal/zephyrpass"
)

type fakeIdP struct {
	server *httptest.Server
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	kid    string
	jpg    []byte
	jpgSum string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	img := stdimg.NewRGBA(stdimg.Rect(0, 0, 8, 8))
	img.Set(0, 0, color.RGBA{R: 12, G: 180, B: 220, A: 255})
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())

	idp := &fakeIdP{
		pub:    pub,
		priv:   priv,
		kid:    "zp-test-1",
		jpg:    buf.Bytes(),
		jpgSum: hex.EncodeToString(sum[:]),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/zephyrpass-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                idp.server.URL,
			"jwks_uri":              idp.server.URL + "/.well-known/jwks.json",
			"avatar_base_url":       idp.server.URL + "/api/v1/avatars",
			"token_verify_endpoint": idp.server.URL + "/api/v1/tokens/verify",
			"users_batch_endpoint":  idp.server.URL + "/api/v1/users/batch",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": idp.kid,
				"x":   base64.RawURLEncoding.EncodeToString(idp.pub),
			}},
		})
	})
	mux.HandleFunc("/api/v1/avatars/101/good.jpg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(idp.jpg)
	})
	mux.HandleFunc("/api/v1/avatars/101/redir.jpg", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, idp.server.URL+"/api/v1/avatars/101/good.jpg", http.StatusFound)
	})
	mux.HandleFunc("/api/v1/avatars/101/badhash.jpg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(idp.jpg)
	})
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (f *fakeIdP) signTicket(t *testing.T, sub, aud, jti, serverFP string, ttl time.Duration) string {
	t.Helper()
	now := time.Now()
	claims := zephyrpass.TicketClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    f.server.URL,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
		AuthVersion:    1,
		ProfileVersion: 2,
		ServerFP:       serverFP,
		Profile:        zephyrpass.Profile{Username: "alice", Nickname: "Alice"},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = f.kid
	tok.Header["typ"] = zephyrpass.TokenTypeTicket
	signed, err := tok.SignedString(f.priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func openZPTestStores(t *testing.T) *store.Stores {
	t.Helper()
	conn, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Exec(db.SchemaSQL); err != nil {
		t.Fatal(err)
	}
	idGen, err := snowflake.New()
	if err != nil {
		t.Fatal(err)
	}
	return store.New(conn, idGen, func() int64 { return time.Now().UnixMilli() })
}

func TestLocalVerifierServerFPAndReplay(t *testing.T) {
	idp := newFakeIdP(t)
	stores := openZPTestStores(t)
	client, err := zephyrpass.NewClient(zephyrpass.ClientConfig{Issuer: idp.server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	verifier := zephyrpass.NewLocalJWKSVerifier(client, stores.ZephyrPass, time.Now)

	aud := "0123456789abcdef0123456789abcdef"
	fpA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// Relay with wrong fingerprint or missing fingerprint (downgrade) fails without consuming JTI.
	badFP := idp.signTicket(t, "101", aud, "jti-fp-1", fpB, time.Minute)
	if _, _, err := verifier.Verify(ctx, badFP, aud, fpA); !errors.Is(err, zephyrpass.ErrTicketInvalid) {
		t.Fatalf("wrong fp err = %v, want ErrTicketInvalid", err)
	}
	noFP := idp.signTicket(t, "101", aud, "jti-fp-2", "", time.Minute)
	if _, _, err := verifier.Verify(ctx, noFP, aud, fpA); !errors.Is(err, zephyrpass.ErrTicketInvalid) {
		t.Fatalf("missing fp err = %v, want ErrTicketInvalid", err)
	}

	// Valid ticket passes, and replaying after transactional consume fails.
	good := idp.signTicket(t, "101", aud, "jti-good", fpA, time.Minute)
	ticket, consume, err := verifier.Verify(ctx, good, aud, fpA)
	if err != nil {
		t.Fatalf("verify good ticket: %v", err)
	}
	if ticket.Sub != "101" || ticket.ServerFP != fpA {
		t.Fatalf("unexpected ticket: %+v", ticket)
	}
	// Before consume runs, ticket remains reusable (for invite_required retry).
	if _, _, err := verifier.Verify(ctx, good, aud, fpA); err != nil {
		t.Fatalf("expected unconsumed ticket still valid: %v", err)
	}
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := consume(ctx, stores.WithTx(tx)); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifier.Verify(ctx, good, aud, fpA); !errors.Is(err, zephyrpass.ErrTicketInvalid) {
		t.Fatalf("replayed ticket err = %v, want ErrTicketInvalid", err)
	}

	// Expired ticket rejected cleanly.
	expired := idp.signTicket(t, "101", aud, "jti-exp", fpA, -time.Minute)
	if _, _, err := verifier.Verify(ctx, expired, aud, fpA); !errors.Is(err, zephyrpass.ErrTicketExpired) {
		t.Fatalf("expired ticket err = %v, want ErrTicketExpired", err)
	}
}

func TestFetchAvatarSecurityChecks(t *testing.T) {
	idp := newFakeIdP(t)
	client, err := zephyrpass.NewClient(zephyrpass.ClientConfig{Issuer: idp.server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := client.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}

	// Happy path.
	data, err := client.FetchAvatar(ctx, idp.server.URL+"/api/v1/avatars/101/good.jpg", idp.jpgSum)
	if err != nil || !bytes.Equal(data, idp.jpg) {
		t.Fatalf("FetchAvatar good failed: err=%v len=%d", err, len(data))
	}
	// Prefix mismatch (SSRF).
	if _, err := client.FetchAvatar(ctx, "http://127.0.0.1:1/evil.jpg", idp.jpgSum); !errors.Is(err, zephyrpass.ErrInvalidAvatar) {
		t.Fatalf("prefix mismatch err = %v, want ErrInvalidAvatar", err)
	}
	// Redirect refused.
	if _, err := client.FetchAvatar(ctx, idp.server.URL+"/api/v1/avatars/101/redir.jpg", idp.jpgSum); !errors.Is(err, zephyrpass.ErrInvalidAvatar) {
		t.Fatalf("redirect err = %v, want ErrInvalidAvatar", err)
	}
	// SHA-256 mismatch refused.
	wrongHash := "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := client.FetchAvatar(ctx, idp.server.URL+"/api/v1/avatars/101/badhash.jpg", wrongHash); !errors.Is(err, zephyrpass.ErrInvalidAvatar) {
		t.Fatalf("hash mismatch err = %v, want ErrInvalidAvatar", err)
	}
}
