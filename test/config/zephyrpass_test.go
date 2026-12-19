package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/config"
)

func TestLoadAppDefaultsToHybridZephyrPass(t *testing.T) {
	path := filepath.Join(t.TempDir(), "zephyr.toml")
	app, err := config.LoadApp(path)
	if err != nil {
		t.Fatal(err)
	}
	if app.AuthMode != config.AuthModeHybrid {
		t.Fatalf("auth_mode = %q, want %q", app.AuthMode, config.AuthModeHybrid)
	}
	if !app.AuthAllowsLocal() || !app.AuthAllowsZephyrPass() {
		t.Fatalf("hybrid mode must allow both local and zephyrpass")
	}
	if app.ZephyrPass.Issuer != config.DefaultZephyrPassIssuer {
		t.Fatalf("issuer = %q, want %q", app.ZephyrPass.Issuer, config.DefaultZephyrPassIssuer)
	}
	if app.ZephyrPass.Verified() {
		t.Fatalf("default config must be zero-config (not verified)")
	}
	if app.ZephyrPass.JWKSRefreshInterval != 5*time.Minute || app.ZephyrPass.ProfileSyncInterval != 15*time.Minute || app.ZephyrPass.RequestTimeout != 10*time.Second {
		t.Fatalf("unexpected zephyrpass intervals: %+v", app.ZephyrPass)
	}
}

func TestLoadAppZephyrPassModesAndValidation(t *testing.T) {
	base := func(extra string) string {
		p := filepath.Join(t.TempDir(), "zephyr.toml")
		body := `
jwt_secret = "0123456789abcdef0123456789abcdef0123456789abcdef"

[server]
host = "127.0.0.1"
advertised_host = "127.0.0.1"
http_port = 8745
voice_port = 8746
db_path = "./data/zephyr.db"

[storage]
base_dir = "./data/objects"
` + extra
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// local_only permits empty issuer.
	localCfg, err := config.LoadApp(base(`
[auth]
mode = "local_only"
access_token_ttl = "15m"
refresh_token_ttl = "720h"
login_rate_limit = 10

[zephyrpass]
issuer = ""
`))
	if err != nil {
		t.Fatalf("local_only config failed: %v", err)
	}
	if !localCfg.AuthAllowsLocal() || localCfg.AuthAllowsZephyrPass() {
		t.Fatalf("unexpected local_only flags")
	}

	// zephyrpass_only with verified credentials.
	zpCfg, err := config.LoadApp(base(`
[auth]
mode = "zephyrpass_only"
access_token_ttl = "15m"
refresh_token_ttl = "720h"
login_rate_limit = 10

[zephyrpass]
issuer = "https://pass.example.com/"
client_id = "app-1"
client_secret = "secret-1"
`))
	if err != nil {
		t.Fatalf("zephyrpass_only config failed: %v", err)
	}
	if zpCfg.AuthAllowsLocal() || !zpCfg.AuthAllowsZephyrPass() || !zpCfg.ZephyrPass.Verified() {
		t.Fatalf("unexpected zephyrpass_only flags: %+v", zpCfg)
	}
	if zpCfg.ZephyrPass.Issuer != "https://pass.example.com" {
		t.Fatalf("issuer should trim trailing slash, got %q", zpCfg.ZephyrPass.Issuer)
	}

	// Invalid auth.mode.
	if _, err := config.LoadApp(base(`
[auth]
mode = "invalid"
access_token_ttl = "15m"
refresh_token_ttl = "720h"
login_rate_limit = 10
`)); err == nil || !strings.Contains(err.Error(), "auth.mode") {
		t.Fatalf("expected auth.mode error, got %v", err)
	}

	// Half-configured client credentials.
	if _, err := config.LoadApp(base(`
[auth]
mode = "hybrid"
access_token_ttl = "15m"
refresh_token_ttl = "720h"
login_rate_limit = 10

[zephyrpass]
client_id = "only-id"
`)); err == nil || !strings.Contains(err.Error(), "client_id") {
		t.Fatalf("expected client_id/client_secret error, got %v", err)
	}

	// Invalid issuer URL when ZephyrPass enabled.
	if _, err := config.LoadApp(base(`
[auth]
mode = "zephyrpass_only"
access_token_ttl = "15m"
refresh_token_ttl = "720h"
login_rate_limit = 10

[zephyrpass]
issuer = "not-a-url"
`)); err == nil || !strings.Contains(err.Error(), "zephyrpass.issuer") {
		t.Fatalf("expected issuer error, got %v", err)
	}
}
