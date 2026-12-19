// Package commandhttp writes durable HTTP command responses without coupling
// the transport-independent realtime package to Echo.
package commandhttp

import (
	"net/http"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/realtime"
)

// OK writes the canonical successful Protocol v2 API envelope used by durable
// command persistence so an idempotent replay reproduces the exact original
// response bytes.
func OK(c *echo.Context, status int, data any) error {
	body, err := realtime.CanonicalSuccessBody(data)
	if err != nil {
		return err
	}
	return c.Blob(status, echo.MIMEApplicationJSONCharsetUTF8, body)
}

// NoContent writes the empty 204 response used by durable command persistence.
func NoContent(c *echo.Context, status int) error {
	return c.NoContent(status)
}

// ReplayDurable writes a completed durable command exactly as its original
// success response.
func ReplayDurable(c *echo.Context, replay realtime.DurableReplay) error {
	if replay.Headers.ETag != "" {
		c.Response().Header().Set("ETag", replay.Headers.ETag)
	}
	if replay.Headers.Location != "" {
		c.Response().Header().Set("Location", replay.Headers.Location)
	}
	if replay.Headers.CacheControl != "" {
		c.Response().Header().Set("Cache-Control", replay.Headers.CacheControl)
	}
	if replay.Headers.Pragma != "" {
		c.Response().Header().Set("Pragma", replay.Headers.Pragma)
	}
	if replay.Status == http.StatusNoContent {
		return c.NoContent(replay.Status)
	}
	return c.Blob(replay.Status, echo.MIMEApplicationJSONCharsetUTF8, replay.Body)
}
