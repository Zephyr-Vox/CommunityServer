package auth_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"zephyr.vox/server/ce/internal/auth"
)

const testIssuer = "a1b2c3d4e5f60718293a4b5c6d7e8f90"

func TestSignAndParseAccess(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	now := time.Now().Truncate(time.Second)

	token, err := auth.SignAccess(secret, testIssuer, 42, 0, 84, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}

	// Verify wire JSON uses iss, decimal string sub/sid, and integer ver.
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected jwt segments: %d", len(parts))
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(rawPayload, &wire); err != nil {
		t.Fatal(err)
	}
	if wire["iss"] != testIssuer {
		t.Fatalf("wire iss = %#v, want %q", wire["iss"], testIssuer)
	}
	if wire["sub"] != "42" {
		t.Fatalf("wire sub = %#v, want decimal string \"42\"", wire["sub"])
	}
	if wire["sid"] != "84" {
		t.Fatalf("wire sid = %#v, want decimal string \"84\"", wire["sid"])
	}
	if ver, ok := wire["ver"].(float64); !ok || ver != 0 {
		t.Fatalf("wire ver = %#v, want 0", wire["ver"])
	}

	claims, err := auth.ParseAccess(secret, testIssuer, token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != testIssuer {
		t.Fatalf("iss = %q, want %q", claims.Issuer, testIssuer)
	}
	if claims.Subject != "42" || claims.UserID != 42 {
		t.Fatalf("sub=%q user_id=%d, want 42", claims.Subject, claims.UserID)
	}
	if claims.Ver != 0 {
		t.Fatalf("ver = %d, want 0", claims.Ver)
	}
	if claims.SID != "84" || claims.LoginSessionID != 84 {
		t.Fatalf("sid=%q login_session_id=%d, want 84", claims.SID, claims.LoginSessionID)
	}
	if claims.ExpiresAt == nil || !claims.ExpiresAt.Time.After(now) {
		t.Fatal("token must have a future expiry")
	}
}

func TestParseAccessRejectsExpired(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	token, err := auth.SignAccess(secret, testIssuer, 1, 0, 2, -time.Minute, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseAccess(secret, testIssuer, token); !errors.Is(err, jwt.ErrTokenExpired) {
		t.Fatalf("expired token err = %v, want jwt.ErrTokenExpired", err)
	}
}

func TestParseAccessRejectsWrongIssuer(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	token, err := auth.SignAccess(secret, testIssuer, 1, 0, 2, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseAccess(secret, "ffffffffffffffffffffffffffffffff", token); err == nil {
		t.Fatal("wrong issuer must be rejected")
	}
	// Empty expectedIssuer skips issuer pinning while still requiring a non-empty iss claim.
	if _, err := auth.ParseAccess(secret, "", token); err != nil {
		t.Fatalf("empty expectedIssuer should accept valid token: %v", err)
	}
}

func TestParseAccessVsParseAccessStrict(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	now := time.Now().Truncate(time.Second)

	// Token expired 2 seconds ago: ParseAccess (5s HTTP leeway) accepts it,
	// while ParseAccessStrict (WS upgrade / auth.update, zero leeway) rejects it.
	slightlyExpired, err := auth.SignAccess(secret, testIssuer, 42, 1, 84, -2*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseAccess(secret, testIssuer, slightlyExpired); err != nil {
		t.Fatalf("ParseAccess within 5s leeway = %v, want nil", err)
	}
	if _, err := auth.ParseAccessStrict(secret, testIssuer, slightlyExpired, now); !errors.Is(err, jwt.ErrTokenExpired) {
		t.Fatalf("ParseAccessStrict on exp < now = %v, want jwt.ErrTokenExpired", err)
	}

	// Exact boundary exp == now must also be rejected by ParseAccessStrict.
	atExpiry, err := auth.SignAccess(secret, testIssuer, 42, 1, 84, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseAccessStrict(secret, testIssuer, atExpiry, now); !errors.Is(err, jwt.ErrTokenExpired) {
		t.Fatalf("ParseAccessStrict on exp == now = %v, want jwt.ErrTokenExpired", err)
	}

	// Future expiry passes ParseAccessStrict and still validates issuer.
	valid, err := auth.SignAccess(secret, testIssuer, 42, 1, 84, 5*time.Second, now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ParseAccessStrict(secret, testIssuer, valid, now)
	if err != nil {
		t.Fatalf("ParseAccessStrict on valid token = %v, want nil", err)
	}
	if claims.UserID != 42 || claims.LoginSessionID != 84 {
		t.Fatalf("strict claims = %+v, want uid=42 sid=84", claims)
	}
	if _, err := auth.ParseAccessStrict(secret, "00000000000000000000000000000000", valid, now); err == nil {
		t.Fatal("ParseAccessStrict must reject wrong issuer")
	}
}

func TestParseAccessRejectsTampered(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	token, err := auth.SignAccess(secret, testIssuer, 1, 0, 2, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Replace a character in the signature. The final base64url character
	// carries ignored padding bits, so mutating only it can leave the decoded
	// signature unchanged (e.g. 'Y' -> 'a'); the second-to-last character is
	// fully significant, so the tamper always changes the signature.
	tampered := []byte(token)
	if tampered[len(tampered)-2] == 'A' {
		tampered[len(tampered)-2] = 'B'
	} else {
		tampered[len(tampered)-2] = 'A'
	}
	if _, err := auth.ParseAccess(secret, testIssuer, string(tampered)); err == nil {
		t.Fatal("tampered token must be rejected")
	}
}

func TestSignAccessIncludesAuthVersion(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	token, err := auth.SignAccess(secret, testIssuer, 7, 9, 11, time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	claims, err := auth.ParseAccess(secret, testIssuer, token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Ver != 9 {
		t.Fatalf("ver = %d, want 9", claims.Ver)
	}
}

func TestSignAccessRejectsInvalidClaims(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	if _, err := auth.SignAccess(secret, testIssuer, 7, 0, 0, time.Hour, time.Now()); !errors.Is(err, auth.ErrInvalidAccessClaims) {
		t.Fatalf("SignAccess missing sid = %v, want ErrInvalidAccessClaims", err)
	}
	if _, err := auth.SignAccess(secret, "", 7, 0, 11, time.Hour, time.Now()); !errors.Is(err, auth.ErrInvalidAccessClaims) {
		t.Fatalf("SignAccess missing issuer = %v, want ErrInvalidAccessClaims", err)
	}
	if _, err := auth.SignAccess(secret, testIssuer, 0, 0, 11, time.Hour, time.Now()); !errors.Is(err, auth.ErrInvalidAccessClaims) {
		t.Fatalf("SignAccess missing user_id = %v, want ErrInvalidAccessClaims", err)
	}
}

func TestParseAccessRejectsMalformedIdentityClaims(t *testing.T) {
	secret := []byte("test-secret-0123456789abcdef0123456789abcdef")
	cases := []struct {
		name   string
		claims auth.Claims
	}{
		{
			name: "missing sid",
			claims: auth.Claims{
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    testIssuer,
					Subject:   "7",
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
			},
		},
		{
			name: "non-decimal sub",
			claims: auth.Claims{
				RegisteredClaims: jwt.RegisteredClaims{
					Issuer:    testIssuer,
					Subject:   "alice",
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
				SID: "11",
			},
		},
		{
			name: "missing issuer",
			claims: auth.Claims{
				RegisteredClaims: jwt.RegisteredClaims{
					Subject:   "7",
					ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
				},
				SID: "11",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, tc.claims).SignedString(secret)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := auth.ParseAccess(secret, "", token); !errors.Is(err, auth.ErrInvalidAccessClaims) {
				t.Fatalf("ParseAccess(%s) = %v, want ErrInvalidAccessClaims", tc.name, err)
			}
		})
	}
}
