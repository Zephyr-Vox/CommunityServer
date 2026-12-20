package auth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/realtime"
)

func newMetadataEcho(t *testing.T, e *env, mode auth.RegistrationMode) *echo.Echo {
	t.Helper()
	base, err := realtime.NewMetadata(e.serverID)
	if err != nil {
		t.Fatal(err)
	}
	base.Auth.RegistrationMode = string(mode)
	app := echo.New()
	app.HTTPErrorHandler = newErrorHandler()
	app.GET("/api/v2/metadata", realtime.MetadataHandlerWithProvider(func(ctx context.Context) (realtime.Metadata, error) {
		meta := base
		inst, err := e.stores.Installation.Get(ctx)
		if err != nil {
			return realtime.Metadata{}, err
		}
		meta.Auth.ActivationRequired = inst.Initialized == 0
		return meta, nil
	}))
	return app
}

func getMetadataAuth(t *testing.T, e *env, mode auth.RegistrationMode) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	newMetadataEcho(t, e, mode).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v2/metadata", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	data := decodeEnvelopeData(t, rec)
	defaultSrv, _ := data["default_server"].(map[string]any)
	if data["protocol_version"] != float64(2) || data["topology"] != "community" || defaultSrv == nil || defaultSrv["id"] != e.serverID {
		t.Fatalf("unexpected v2 metadata envelope: %+v", data)
	}
	if _, hasLegacy := data["default_server_id"]; hasLegacy {
		t.Fatalf("metadata must not include redundant default_server_id: %+v", data)
	}
	if data["media_base_url"] != "/api/v2/media" {
		t.Fatalf("media_base_url = %v, want /api/v2/media", data["media_base_url"])
	}
	authObj, ok := data["auth"].(map[string]any)
	if !ok {
		t.Fatalf("auth missing from metadata: %+v", data)
	}
	return authObj
}

func TestMetadataAuthRequiresActivation(t *testing.T) {
	e := newEnv(t)
	resp := getMetadataAuth(t, e, auth.RegistrationInviteOnly)

	if resp["registration_mode"] != "invite_only" {
		t.Fatalf("registration_mode = %v, want invite_only", resp["registration_mode"])
	}
	if resp["activation_required"] != true {
		t.Fatalf("activation_required = %v, want true", resp["activation_required"])
	}
}

func TestMetadataAuthNoActivationAfterOwner(t *testing.T) {
	e := newEnv(t)
	mgr, err := auth.NewActivationManager(e.stores, e.secret)
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := mgr.EnsureCode(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Activate(t.Context(), "activation-owner-0001", code, "boss", "secret123", "", "dev-owner-1"); err != nil {
		t.Fatal(err)
	}

	resp := getMetadataAuth(t, e, auth.RegistrationInviteOnly)
	if resp["activation_required"] != false {
		t.Fatalf("activation_required = %v, want false", resp["activation_required"])
	}
}

func TestMetadataAuthReportsOpenMode(t *testing.T) {
	e := newEnv(t)
	resp := getMetadataAuth(t, e, auth.RegistrationOpen)

	if resp["registration_mode"] != "open" {
		t.Fatalf("registration_mode = %v, want open", resp["registration_mode"])
	}
}
