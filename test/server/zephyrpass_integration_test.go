package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	stdimg "image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/config"
	"zephyr.vox/server/ce/internal/server"
	"zephyr.vox/server/ce/internal/zephyrpass"
)

type mockZephyrPassServer struct {
	mu           sync.Mutex
	server       *httptest.Server
	pub          ed25519.PublicKey
	priv         ed25519.PrivateKey
	kid          string
	clientID     string
	clientSecret string
	usedJTIs     map[string]bool
	verifyCalls  int
	batchUsers   []zephyrpass.PublicUser
	avatarBytes  []byte
	avatarHash   string
}

func newMockZephyrPassServer(t *testing.T, clientID, clientSecret string) *mockZephyrPassServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	img := stdimg.NewRGBA(stdimg.Rect(0, 0, 16, 16))
	img.Set(1, 1, color.RGBA{R: 50, G: 120, B: 240, A: 255})
	if err := jpeg.Encode(&buf, img, nil); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())

	m := &mockZephyrPassServer{
		pub:          pub,
		priv:         priv,
		kid:          "zp-int-1",
		clientID:     clientID,
		clientSecret: clientSecret,
		usedJTIs:     make(map[string]bool),
		avatarBytes:  buf.Bytes(),
		avatarHash:   hex.EncodeToString(sum[:]),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/zephyrpass-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                m.server.URL,
			"jwks_uri":              m.server.URL + "/.well-known/jwks.json",
			"avatar_base_url":       m.server.URL + "/api/v1/avatars",
			"token_verify_endpoint": m.server.URL + "/api/v1/tokens/verify",
			"users_batch_endpoint":  m.server.URL + "/api/v1/users/batch",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": m.kid,
				"x":   base64.RawURLEncoding.EncodeToString(m.pub),
			}},
		})
	})
	mux.HandleFunc("/api/v1/avatars/1001/v1.jpg", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(m.avatarBytes)
	})
	mux.HandleFunc("/api/v1/tokens/verify", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.verifyCalls++
		m.mu.Unlock()
		cid, csec, ok := r.BasicAuth()
		if !ok || cid != m.clientID || csec != m.clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "oauth.invalid_client", "message": "invalid client"})
			return
		}
		var req struct {
			Token    string `json:"token"`
			Audience string `json:"audience"`
			ServerFP string `json:"server_fp"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tok, err := jwt.ParseWithClaims(req.Token, &zephyrpass.TicketClaims{}, func(*jwt.Token) (any, error) { return m.pub, nil })
		if err != nil || !tok.Valid {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "auth.unauthorized", "message": "invalid ticket"})
			return
		}
		claims := tok.Claims.(*zephyrpass.TicketClaims)
		if req.Audience != "" && claims.Audience[0] != req.Audience {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "request.invalid_parameters", "message": "aud mismatch"})
			return
		}
		m.mu.Lock()
		used := m.usedJTIs[claims.ID]
		if !used {
			m.usedJTIs[claims.ID] = true
		}
		m.mu.Unlock()
		if used {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"code": "auth.unauthorized", "message": "replayed"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": "ok",
			"data": map[string]any{
				"sub":             claims.Subject,
				"audience":        claims.Audience[0],
				"jti":             claims.ID,
				"auth_version":    claims.AuthVersion,
				"profile_version": claims.ProfileVersion,
				"server_fp":       claims.ServerFP,
				"profile":         claims.Profile,
			},
		})
	})
	mux.HandleFunc("/api/v1/users/batch", func(w http.ResponseWriter, r *http.Request) {
		cid, csec, ok := r.BasicAuth()
		if !ok || cid != m.clientID || csec != m.clientSecret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		users := append([]zephyrpass.PublicUser(nil), m.batchUsers...)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": "ok",
			"data": map[string]any{"users": users},
		})
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockZephyrPassServer) signTicket(t *testing.T, sub, aud, jti string, authVer, profileVer int64, profile zephyrpass.Profile) string {
	t.Helper()
	now := time.Now()
	claims := zephyrpass.TicketClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    m.server.URL,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{aud},
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)),
		},
		AuthVersion:    authVer,
		ProfileVersion: profileVer,
		Profile:        profile,
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = m.kid
	tok.Header["typ"] = zephyrpass.TokenTypeTicket
	signed, err := tok.SignedString(m.priv)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func authedReq(t *testing.T, app *server.App, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	} else {
		rdr = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost || method == http.MethodPatch || method == http.MethodPut || method == http.MethodDelete {
		req.Header.Set("Idempotency-Key", fmt.Sprintf("zp-test-%d", time.Now().UnixNano()))
	}
	rec := httptest.NewRecorder()
	app.Echo().ServeHTTP(rec, req)
	return rec
}

func newZPApp(t *testing.T, dir, authMode, regMode, issuer, clientID, clientSecret string) (*server.App, string) {
	t.Helper()
	cfg := testConfigFull(dir, 8745, regMode, 1200)
	cfg.AuthMode = authMode
	cfg.ZephyrPass = config.ZephyrPassConfig{
		Issuer:              issuer,
		ClientID:            clientID,
		ClientSecret:        clientSecret,
		JWKSRefreshInterval: 5 * time.Minute,
		ProfileSyncInterval: 15 * time.Minute,
		RequestTimeout:      5 * time.Second,
	}
	app, err := server.New(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { app.Close() })
	rec := get(t, app, "/api/v2/metadata")
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata = %d %s", rec.Code, rec.Body.String())
	}
	var env struct {
		Data struct {
			Auth struct {
				Mode       string `json:"mode"`
				ZephyrPass *struct {
					Issuer          string `json:"issuer"`
					Audience        string `json:"audience"`
					VerifiedClient  bool   `json:"verified_client"`
					RequireServerFP bool   `json:"require_server_fp"`
				} `json:"zephyrpass"`
			} `json:"auth"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if env.Data.Auth.Mode != authMode {
		t.Fatalf("metadata auth.mode = %q, want %q", env.Data.Auth.Mode, authMode)
	}
	instID := ""
	if env.Data.Auth.ZephyrPass != nil {
		instID = env.Data.Auth.ZephyrPass.Audience
	}
	return app, instID
}

func TestServerFailFastAndIssuerMismatch(t *testing.T) {
	// Unreachable issuer fails fast at startup.
	cfg := testConfigFull(t.TempDir(), 8745, "open", 1200)
	cfg.AuthMode = config.AuthModeHybrid
	cfg.ZephyrPass = config.ZephyrPassConfig{
		Issuer:         "http://127.0.0.1:1",
		RequestTimeout: 500 * time.Millisecond,
	}
	if _, err := server.New(cfg, testLogger(t)); err == nil {
		t.Fatal("expected fail-fast error for unreachable ZephyrPass issuer")
	}

	// Changing issuer against an existing DB fails fast.
	idpA := newMockZephyrPassServer(t, "", "")
	idpB := newMockZephyrPassServer(t, "", "")
	dir := t.TempDir()
	appA, _ := newZPApp(t, dir, config.AuthModeHybrid, "open", idpA.server.URL, "", "")
	_ = appA.Close()

	cfgB := testConfigFull(dir, 8745, "open", 1200)
	cfgB.AuthMode = config.AuthModeHybrid
	cfgB.ZephyrPass = config.ZephyrPassConfig{Issuer: idpB.server.URL, RequestTimeout: 2 * time.Second}
	if _, err := server.New(cfgB, testLogger(t)); err == nil || !strings.Contains(err.Error(), "issuer mismatch") {
		t.Fatalf("expected issuer mismatch error, got %v", err)
	}
}

func TestHybridZeroConfigFlowAndAvatarMirror(t *testing.T) {
	idp := newMockZephyrPassServer(t, "", "")
	app, instID := newZPApp(t, t.TempDir(), config.AuthModeHybrid, "invite_only", idp.server.URL, "", "")

	// Activate first owner via 1-RTT ZephyrPass ticket.
	code, ok, err := app.EnsureActivationCode(context.Background())
	if err != nil || !ok {
		t.Fatalf("EnsureActivationCode: ok=%v err=%v", ok, err)
	}
	ownerTicket := idp.signTicket(t, "1001", instID, "jti-owner-act", 1, 1, zephyrpass.Profile{Username: "alice", Nickname: "Alice"})
	rec := postJSONIdempotency(t, app, "/api/v2/admin/activate/zephyrpass", "zp-activate-owner-0001",
		fmt.Sprintf(`{"code":%q,"ticket":%q,"device_id":"dev-owner"}`, code, ownerTicket))
	if rec.Code != http.StatusCreated {
		t.Fatalf("activate zephyrpass = %d %s", rec.Code, rec.Body.String())
	}
	var ownerEnv struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &ownerEnv)
	if ownerEnv.Data.AccessToken == "" {
		t.Fatalf("1-RTT activate/zephyrpass missing access_token: %s", rec.Body.String())
	}

	// Replaying the same zero-config ticket on login fails.
	replayRec := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-owner"}`, ownerTicket))
	if replayRec.Code != http.StatusUnauthorized || !strings.Contains(replayRec.Body.String(), api.CodeTicketInvalid) {
		t.Fatalf("replay = %d %s", replayRec.Code, replayRec.Body.String())
	}

	// ZephyrPass user cannot call local nickname or password mutation.
	patchMe := authedReq(t, app, http.MethodPatch, "/api/v2/me", ownerEnv.Data.AccessToken, `{"nickname":"Hack"}`)
	if patchMe.Code != http.StatusForbidden || !strings.Contains(patchMe.Body.String(), api.CodeManagedExternally) {
		t.Fatalf("PATCH /me for zp user = %d %s", patchMe.Code, patchMe.Body.String())
	}
	pwMe := authedReq(t, app, http.MethodPost, "/api/v2/me/password", ownerEnv.Data.AccessToken, `{"current_password":"Password1","new_password":"Password2"}`)
	if pwMe.Code != http.StatusForbidden || !strings.Contains(pwMe.Body.String(), api.CodeManagedExternally) {
		t.Fatalf("POST /me/password for zp user = %d %s", pwMe.Code, pwMe.Body.String())
	}

	// Create invite and register local "alice" (coexists peacefully with ZephyrPass "alice").
	invRec := authedReq(t, app, http.MethodPost, serverPath(app, "/invites"), ownerEnv.Data.AccessToken, `{"role_key":"member","max_uses":2}`)
	if invRec.Code != http.StatusCreated {
		t.Fatalf("create invite = %d %s", invRec.Code, invRec.Body.String())
	}
	var invEnv struct {
		Data struct {
			Code string `json:"code"`
		} `json:"data"`
	}
	_ = json.Unmarshal(invRec.Body.Bytes(), &invEnv)

	regLocal := postJSON(t, app, "/api/v2/auth/local/register", fmt.Sprintf(`{"username":"alice","password":"Password1","invite":%q,"device_id":"dev-local"}`, invEnv.Data.Code))
	if regLocal.Code != http.StatusCreated {
		t.Fatalf("local alice register = %d %s", regLocal.Code, regLocal.Body.String())
	}
	localToken, _ := dataOf(t, regLocal)["access_token"].(string)
	// Local account calling /api/v2/me/profile/sync gets 403 auth.managed_locally.
	localSync := authedReq(t, app, http.MethodPost, "/api/v2/me/profile/sync", localToken, `{"ticket":"dummy"}`)
	if localSync.Code != http.StatusForbidden || !strings.Contains(localSync.Body.String(), api.CodeManagedLocally) {
		t.Fatalf("local /me/profile/sync = %d %s, want 403 auth.managed_locally", localSync.Code, localSync.Body.String())
	}

	// New ZephyrPass user without invite gets auth.invite_required WITHOUT consuming JTI.
	newTicket := idp.signTicket(t, "1002", instID, "jti-new-user", 1, 1, zephyrpass.Profile{Username: "bob", Nickname: "Bob"})
	missInv := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-bob"}`, newTicket))
	if missInv.Code != http.StatusBadRequest || !strings.Contains(missInv.Body.String(), api.CodeInviteRequired) {
		t.Fatalf("missing invite = %d %s", missInv.Code, missInv.Body.String())
	}
	// Resubmitting the exact same ticket WITH invite succeeds in zero-config mode.
	withInv := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-bob","invite":%q}`, newTicket, invEnv.Data.Code))
	if withInv.Code != http.StatusOK {
		t.Fatalf("bob zp login with invite = %d %s", withInv.Code, withInv.Body.String())
	}

	// Sync profile updates nickname and mirrors avatar asynchronously.
	avatarURL := idp.server.URL + "/api/v1/avatars/1001/v1.jpg"
	avatarHash := idp.avatarHash
	syncTicket := idp.signTicket(t, "1001", instID, "jti-sync-pver2", 1, 2, zephyrpass.Profile{
		Username:   "alice2",
		Nickname:   "Alice Updated",
		AvatarURL:  &avatarURL,
		AvatarHash: &avatarHash,
	})
	syncRec := authedReq(t, app, http.MethodPost, "/api/v2/me/profile/sync", ownerEnv.Data.AccessToken, fmt.Sprintf(`{"ticket":%q}`, syncTicket))
	if syncRec.Code != http.StatusOK {
		t.Fatalf("profile sync = %d %s", syncRec.Code, syncRec.Body.String())
	}

	// Wait briefly for background avatar mirror to persist and serve on /api/v2/avatars/:file.
	var avatarFile string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		meRec := authedReq(t, app, http.MethodGet, "/api/v2/me", ownerEnv.Data.AccessToken, "")
		var meEnv struct {
			Data struct {
				AuthSource string  `json:"auth_source"`
				Nickname   string  `json:"nickname"`
				Avatar     *string `json:"avatar"`
				AvatarHash *string `json:"avatar_hash"`
			} `json:"data"`
		}
		_ = json.Unmarshal(meRec.Body.Bytes(), &meEnv)
		if meEnv.Data.AuthSource != "zephyrpass" || meEnv.Data.Nickname != "Alice Updated" {
			t.Fatalf("unexpected /me: %s", meRec.Body.String())
		}
		if meEnv.Data.Avatar != nil && *meEnv.Data.Avatar != "" {
			if meEnv.Data.AvatarHash == nil || *meEnv.Data.AvatarHash != avatarHash {
				t.Fatalf("avatar_hash = %v, want %s", meEnv.Data.AvatarHash, avatarHash)
			}
			avatarFile = *meEnv.Data.Avatar
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if avatarFile == "" {
		t.Fatal("expected mirrored avatar filename on /api/v2/me")
	}
	imgRec := get(t, app, "/api/v2/avatars/"+avatarFile)
	if imgRec.Code != http.StatusOK || !bytes.Equal(imgRec.Body.Bytes(), idp.avatarBytes) {
		t.Fatalf("mirrored avatar GET = %d len=%d", imgRec.Code, imgRec.Body.Len())
	}

	// Higher remote auth_version kicks existing session immediately.
	pwResetTicket := idp.signTicket(t, "1001", instID, "jti-owner-ver2", 2, 2, zephyrpass.Profile{Username: "alice2", Nickname: "Alice Updated"})
	resetLogin := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-owner-2"}`, pwResetTicket))
	if resetLogin.Code != http.StatusOK {
		t.Fatalf("login after global password change = %d %s", resetLogin.Code, resetLogin.Body.String())
	}
	staleMe := authedReq(t, app, http.MethodGet, "/api/v2/me", ownerEnv.Data.AccessToken, "")
	if staleMe.Code != http.StatusUnauthorized {
		t.Fatalf("old session should be revoked after higher remote auth_version, got %d %s", staleMe.Code, staleMe.Body.String())
	}
}

func TestZephyrPassOnlyModeAndVerifiedMode(t *testing.T) {
	idp := newMockZephyrPassServer(t, "cs-app-1", "cs-secret-1")
	app, instID := newZPApp(t, t.TempDir(), config.AuthModeZephyrPassOnly, "invite_only", idp.server.URL, "cs-app-1", "cs-secret-1")

	// Local endpoints are rejected with auth.method_disabled.
	localReg := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"bob","password":"Password1","device_id":"d1"}`)
	if localReg.Code != http.StatusForbidden || !strings.Contains(localReg.Body.String(), api.CodeMethodDisabled) {
		t.Fatalf("local register in zephyrpass_only = %d %s", localReg.Code, localReg.Body.String())
	}
	localLogin := postJSON(t, app, "/api/v2/auth/local/login", `{"username":"bob","password":"Password1","device_id":"d1"}`)
	if localLogin.Code != http.StatusForbidden || !strings.Contains(localLogin.Body.String(), api.CodeMethodDisabled) {
		t.Fatalf("local login in zephyrpass_only = %d %s", localLogin.Code, localLogin.Body.String())
	}

	// Verified mode on invite_only MUST reject missing invite BEFORE calling
	// remote /api/v1/tokens/verify so the single-use ticket is not burned.
	ticket := idp.signTicket(t, "2001", instID, "jti-verified-1", 1, 1, zephyrpass.Profile{Username: "carol", Nickname: "Carol"})
	missingInv := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-carol"}`, ticket))
	if missingInv.Code != http.StatusBadRequest || !strings.Contains(missingInv.Body.String(), api.CodeInviteRequired) {
		t.Fatalf("verified missing invite = %d %s", missingInv.Code, missingInv.Body.String())
	}
	idp.mu.Lock()
	callsBeforeInvite := idp.verifyCalls
	idp.mu.Unlock()
	if callsBeforeInvite != 0 {
		t.Fatalf("verified mode burned ticket by calling /tokens/verify %d times before checking invite", callsBeforeInvite)
	}

	// Activate owner, create an invite, and redeem the exact same ticket!
	actCode, _, err := app.EnsureActivationCode(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ownerTicket := idp.signTicket(t, "2000", instID, "jti-verified-owner", 1, 1, zephyrpass.Profile{Username: "owner", Nickname: "Owner"})
	actRec := postJSONIdempotency(t, app, "/api/v2/admin/activate/zephyrpass", "zp-verified-owner-01",
		fmt.Sprintf(`{"code":%q,"ticket":%q,"device_id":"dev-owner"}`, actCode, ownerTicket))
	if actRec.Code != http.StatusCreated {
		t.Fatalf("verified activate = %d %s", actRec.Code, actRec.Body.String())
	}
	ownerTok, _ := dataOf(t, actRec)["access_token"].(string)
	invRec := authedReq(t, app, http.MethodPost, serverPath(app, "/invites"), ownerTok, `{"role_key":"member","max_uses":1}`)
	if invRec.Code != http.StatusCreated {
		t.Fatalf("create invite = %d %s", invRec.Code, invRec.Body.String())
	}
	invCode, _ := dataOf(t, invRec)["code"].(string)

	rec := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-carol","invite":%q}`, ticket, invCode))
	if rec.Code != http.StatusOK {
		t.Fatalf("verified login with unburned ticket = %d %s", rec.Code, rec.Body.String())
	}
	replay := postJSON(t, app, "/api/v2/auth/zephyrpass/login", fmt.Sprintf(`{"ticket":%q,"device_id":"dev-carol"}`, ticket))
	if replay.Code != http.StatusUnauthorized || !strings.Contains(replay.Body.String(), api.CodeTicketInvalid) {
		t.Fatalf("verified replay = %d %s", replay.Code, replay.Body.String())
	}
}
