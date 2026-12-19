package api_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/validation"
)

type sampleRequest struct {
	Username string `json:"username" validate:"required,username"`
	Password string `json:"password" validate:"required,password"`
}

type echoData struct {
	Username string `json:"username"`
}

func newApp(t *testing.T) *echo.Echo {
	t.Helper()
	app := echo.New()
	app.Validator = validation.New()
	app.HTTPErrorHandler = api.NewErrorHandler(slog.New(slog.NewTextHandler(io.Discard, nil)))
	return app
}

func postJSON(t *testing.T, app *echo.Echo, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return resp
}

func TestBindValid(t *testing.T) {
	app := newApp(t)
	app.POST("/", func(c *echo.Context) error {
		var req sampleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		return api.OK(c, http.StatusOK, echoData{Username: req.Username})
	})

	rec := postJSON(t, app, "/", `{"username":"alice01","password":"secret123"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeOK {
		t.Fatalf("envelope = %+v, want success", resp)
	}
	if _, hasMessage := resp["message"]; hasMessage {
		t.Fatalf("success envelope must omit message: %+v", resp)
	}
	if _, hasRetryable := resp["retryable"]; hasRetryable {
		t.Fatalf("success envelope must omit retryable: %+v", resp)
	}
	data, ok := resp["data"].(map[string]any)
	if !ok || data["username"] != "alice01" {
		t.Fatalf("data = %v, want username", resp["data"])
	}
}

func TestBindValidationCarriesFieldMessages(t *testing.T) {
	app := newApp(t)
	app.POST("/", func(c *echo.Context) error {
		var req sampleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		return c.NoContent(http.StatusOK)
	})

	rec := postJSON(t, app, "/", `{"username":"x","password":"secret"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeInvalidParameters {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeInvalidParameters)
	}
	if resp["message"] != api.MessageInvalidRequest {
		t.Fatalf("message = %v, want uniform invalid request parameters", resp["message"])
	}
	if _, hasData := resp["data"]; hasData {
		t.Fatalf("error envelope must omit data: %+v", resp)
	}
	if retryable, ok := resp["retryable"].(bool); !ok || retryable {
		t.Fatalf("retryable = %v, want false", resp["retryable"])
	}
	details, ok := resp["details"].(map[string]any)
	if !ok {
		t.Fatalf("details missing: %+v", resp)
	}
	fields, ok := details["fields"].(map[string]any)
	if !ok {
		t.Fatalf("details.fields missing: %v", resp["details"])
	}
	if username, _ := fields["username"].(string); username == "" {
		t.Fatalf("username message missing: %v", fields)
	}
	if password, _ := fields["password"].(string); password == "" {
		t.Fatalf("password message missing: %v", fields)
	}
}

func TestBindMalformedRequestUsesGlobalCode(t *testing.T) {
	app := newApp(t)
	app.POST("/", func(c *echo.Context) error {
		var req sampleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		return c.NoContent(http.StatusOK)
	})

	rec := postJSON(t, app, "/", `{`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", rec.Code)
	}
	if resp := decodeEnvelope(t, rec); resp["code"] != api.CodeMalformedRequest {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeMalformedRequest)
	}
}

func TestBindUnsupportedMediaTypePassesThrough(t *testing.T) {
	app := newApp(t)
	app.POST("/", func(c *echo.Context) error {
		var req sampleRequest
		if err := api.Bind(c, &req); err != nil {
			return err
		}
		return c.NoContent(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"username":"alice01","password":"secret123"}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMETextPlain)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
	if resp := decodeEnvelope(t, rec); resp["code"] != api.CodeUnsupportedMedia {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeUnsupportedMedia)
	}
}

func TestErrorHandlerKeepsBusinessCode(t *testing.T) {
	app := newApp(t)
	app.GET("/", func(c *echo.Context) error {
		return api.NewError(api.CodeUsernameTaken, http.StatusConflict, "username taken")
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status = %d, want 409", rec.Code)
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeUsernameTaken || resp["message"] != "username taken" {
		t.Fatalf("envelope = %+v, want code %s", resp, api.CodeUsernameTaken)
	}
}

func TestErrorHandlerUsesGenericCodeForMiddlewareErrors(t *testing.T) {
	app := newApp(t)
	app.GET("/", func(c *echo.Context) error {
		return echo.ErrUnauthorized
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeUnauthorized {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeUnauthorized)
	}
}

func TestErrorHandlerMethodNotAllowed(t *testing.T) {
	app := newApp(t)
	app.GET("/", func(c *echo.Context) error {
		return echo.ErrMethodNotAllowed
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", rec.Code)
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeMethodNotAllowed {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeMethodNotAllowed)
	}
}

func TestErrorHandlerUnexpectedIs500Generic(t *testing.T) {
	app := newApp(t)
	app.GET("/", func(c *echo.Context) error {
		return errors.New("boom")
	})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	resp := decodeEnvelope(t, rec)
	if resp["code"] != api.CodeInternal {
		t.Fatalf("code = %v, want %s", resp["code"], api.CodeInternal)
	}
}

func TestErrorHandlerLogsUnhandledWithAPIModule(t *testing.T) {
	var buf bytes.Buffer
	app := echo.New()
	app.HTTPErrorHandler = api.NewErrorHandler(slog.New(slog.NewTextHandler(&buf, nil)))
	app.GET("/boom", func(c *echo.Context) error { return errors.New("boom") })

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if !strings.Contains(buf.String(), "unhandled error") || !strings.Contains(buf.String(), "module=api") {
		t.Fatalf("unhandled error not logged with api module: %q", buf.String())
	}
}
