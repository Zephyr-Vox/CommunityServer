package realtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/realtime"
)

func TestMetadataV2StructureAndHandler(t *testing.T) {
	meta, err := realtime.NewMetadata(testServerID)
	if err != nil {
		t.Fatal(err)
	}
	if meta.ProtocolVersion != 2 || meta.Topology != "community" || meta.DefaultServer == nil || meta.DefaultServer.ID != testServerID {
		t.Fatalf("metadata top-level = %+v", meta)
	}
	if meta.Gateway.Name != "ZephyrVox" || meta.Gateway.Version == "" || meta.MediaBaseURL != "/api/v2/media" {
		t.Fatalf("metadata gateway/media = %+v", meta)
	}
	if meta.Realtime.WSURL != "/api/v2/ws" || meta.Realtime.MaxInflightCommands != 16 || meta.Realtime.HelloTimeoutMS != 10_000 || meta.Realtime.ResyncRoundTimeoutMS != 15_000 || meta.Realtime.MaxResyncRounds != 3 || meta.Realtime.MaxInboundFrameBytes != 65536 || meta.Realtime.MaxOutboundFrameBytes != 262144 {
		t.Fatalf("metadata realtime = %+v", meta.Realtime)
	}
	if meta.Voice.SessionTTLMS != 90_000 || meta.Voice.LivenessTimeoutMS != 20_000 || meta.Voice.DetachGraceMS != 15_000 || meta.Voice.MaxPacketSize != 1200 || len(meta.Voice.Codecs) != 1 || meta.Voice.Codecs[0].Name != "opus" || len(meta.Voice.StreamTypes) != 2 {
		t.Fatalf("metadata voice = %+v", meta.Voice)
	}

	// Serve local_only metadata via MetadataHandler and verify disjoint v2
	// envelope, omitted auth.zephyrpass, and absence of any static voice.endpoint.
	localMeta := meta
	localMeta.Auth.Mode = "local_only"
	localMeta.Auth.ZephyrPass = nil

	e := echo.New()
	e.HTTPErrorHandler = api.NewErrorHandler(slog.Default())
	e.GET("/api/v2/metadata", realtime.MetadataHandler(localMeta))

	req := httptest.NewRequest(http.MethodGet, "/api/v2/metadata", nil)
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v2/metadata status = %d body = %s", rec.Code, rec.Body.String())
	}

	var rawEnv struct {
		Code string `json:"code"`
		Data struct {
			ProtocolVersion int                        `json:"protocol_version"`
			Topology        string                     `json:"topology"`
			DefaultServer   *realtime.MetadataServer   `json:"default_server"`
			Auth            map[string]json.RawMessage `json:"auth"`
			Voice           map[string]json.RawMessage `json:"voice"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rawEnv); err != nil {
		t.Fatal(err)
	}
	if rawEnv.Code != api.CodeOK || rawEnv.Data.ProtocolVersion != 2 || rawEnv.Data.Topology != "community" || rawEnv.Data.DefaultServer == nil || rawEnv.Data.DefaultServer.ID != testServerID {
		t.Fatalf("local metadata envelope = %+v", rawEnv)
	}
	if _, hasEndpoint := rawEnv.Data.Voice["endpoint"]; hasEndpoint {
		t.Fatalf("Protocol v2 metadata must not expose static voice.endpoint: %s", rec.Body.String())
	}
	if _, hasZP := rawEnv.Data.Auth["zephyrpass"]; hasZP {
		t.Fatalf("local_only metadata must omit auth.zephyrpass: %s", rec.Body.String())
	}

	// Serve hybrid metadata with ZephyrPass audience + require_server_fp via MetadataHandlerWithProvider.
	hybridMeta := meta
	hybridMeta.Auth = realtime.MetadataAuth{
		Mode:               "hybrid",
		RegistrationMode:   "invite_only",
		ActivationRequired: true,
		ZephyrPass: &realtime.MetadataAuthZephyrPass{
			Issuer:          "https://pass.zephyrvox.top",
			Audience:        testServerID,
			VerifiedClient:  false,
			RequireServerFP: true,
		},
	}

	e2 := echo.New()
	e2.HTTPErrorHandler = api.NewErrorHandler(slog.Default())
	e2.GET("/api/v2/metadata", realtime.MetadataHandlerWithProvider(func(context.Context) (realtime.Metadata, error) {
		return hybridMeta, nil
	}))
	e2.GET("/api/v2/metadata-nil", realtime.MetadataHandlerWithProvider(nil))

	rec2 := httptest.NewRecorder()
	e2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/api/v2/metadata", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("hybrid metadata status = %d body = %s", rec2.Code, rec2.Body.String())
	}
	var decoded struct {
		Code string            `json:"code"`
		Data realtime.Metadata `json:"data"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Code != api.CodeOK || !decoded.Data.Auth.ActivationRequired || decoded.Data.Auth.ZephyrPass == nil {
		t.Fatalf("hybrid metadata = %+v", decoded)
	}
	zp := decoded.Data.Auth.ZephyrPass
	if zp.Issuer != "https://pass.zephyrvox.top" || zp.Audience != testServerID || zp.VerifiedClient || !zp.RequireServerFP {
		t.Fatalf("metadata auth.zephyrpass = %+v", zp)
	}

	recNil := httptest.NewRecorder()
	e2.ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/api/v2/metadata-nil", nil))
	if recNil.Code != http.StatusInternalServerError {
		t.Fatalf("nil provider status = %d, want 500", recNil.Code)
	}
	var errEnv api.ErrorEnvelope
	if err := json.Unmarshal(recNil.Body.Bytes(), &errEnv); err != nil {
		t.Fatal(err)
	}
	if errEnv.Code != api.CodeInternal {
		t.Fatalf("nil provider error = %+v", errEnv)
	}
}

func TestNewMetadataValidationAndVoiceEndpointValidation(t *testing.T) {
	for _, invalidServerID := range []string{"", "UPPER", "has space", "bad/id"} {
		if _, err := realtime.NewMetadata(invalidServerID); !errors.Is(err, realtime.ErrInvalidMetadata) {
			t.Errorf("NewMetadata(%q) = %v, want ErrInvalidMetadata", invalidServerID, err)
		}
	}
	if _, err := realtime.NewMetadataFromRegistry(testServerID, nil); !errors.Is(err, realtime.ErrInvalidMetadata) {
		t.Fatalf("NewMetadataFromRegistry(nil) = %v, want ErrInvalidMetadata", err)
	}

	validEndpoints := []struct {
		host string
		port int
	}{
		{"127.0.0.1", 8745},
		{"voice.zephyrvox.top", 9000},
		{"::1", 65535},
	}
	for _, tc := range validEndpoints {
		ep, err := realtime.ValidateVoiceEndpoint(tc.host, tc.port)
		if err != nil || ep.Host != tc.host || ep.Port != tc.port {
			t.Errorf("ValidateVoiceEndpoint(%q, %d) = (%+v, %v), want valid", tc.host, tc.port, ep, err)
		}
	}
	invalidEndpoints := []struct {
		host string
		port int
	}{
		{"", 8745},
		{"0.0.0.0", 8745},
		{"::", 8745},
		{"[::]", 8745},
		{"127.0.0.1", 0},
		{"127.0.0.1", 65536},
		{"-invalid.host", 8745},
		{"bad..host", 8745},
	}
	for _, tc := range invalidEndpoints {
		if _, err := realtime.ValidateVoiceEndpoint(tc.host, tc.port); !errors.Is(err, realtime.ErrInvalidMetadata) {
			t.Errorf("ValidateVoiceEndpoint(%q, %d) = %v, want ErrInvalidMetadata", tc.host, tc.port, err)
		}
	}
}
