package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"

	"zephyr.vox/server/ce/internal/api"
)

const requestIDHeader = "X-Request-ID"

// requestIDMiddleware propagates a valid client X-Request-ID (1-64 printable
// ASCII characters without spaces) or generates a 32-hex random ID per request
// and echoes it on the response header.
func requestIDMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			reqID := c.Request().Header.Get(requestIDHeader)
			if !validRequestID(reqID) {
				reqID = generateRequestID()
			}
			c.Request().Header.Set(requestIDHeader, reqID)
			c.Response().Header().Set(requestIDHeader, reqID)
			return next(c)
		}
	}
}

// validRequestID reports whether id is 1-64 visible printable ASCII characters.
func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

// generateRequestID returns 16 random bytes encoded as 32 lowercase hex chars.
func generateRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// requireServerID validates that :server_id matches CommunityServer's sole
// installation_id, returning 404 server.not_found otherwise.
func requireServerID(expectedServerID string) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if c.Param("server_id") != expectedServerID {
				return api.NewError(api.CodeServerNotFound, http.StatusNotFound, "server not found")
			}
			return next(c)
		}
	}
}

// requestLogging returns Echo's request logger wired to a.logger with the
// [http] module. Each request is one prose line, e.g.
//
//	GET /api/v2/metadata -> 200 (1.2ms) from 127.0.0.1
//
// Severity follows the response status: successful 2xx/3xx are routine Info,
// 4xx are Warn, 5xx are Error.
func (a *App) requestLogging() echo.MiddlewareFunc {
	log := a.logger.With("module", "http")
	return middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogMethod:   true,
		LogURIPath:  true,
		LogStatus:   true,
		LogLatency:  true,
		LogRemoteIP: true,
		LogValuesFunc: func(_ *echo.Context, v middleware.RequestLoggerValues) error {
			msg := fmt.Sprintf("%s %s -> %d (%s) from %s", v.Method, v.URIPath, v.Status, v.Latency, v.RemoteIP)
			if v.Error != nil {
				msg += ": " + v.Error.Error()
			}
			log.Log(context.Background(), requestLogLevel(v.Status), msg)
			return nil
		},
	})
}

// requestLogLevel maps a response status to the log level: successful
// 2xx/3xx are Info, client errors are Warn, server errors are Error.
func requestLogLevel(status int) slog.Level {
	switch {
	case status >= http.StatusOK && status < http.StatusBadRequest:
		return slog.LevelInfo
	case status >= http.StatusBadRequest && status < http.StatusInternalServerError:
		return slog.LevelWarn
	default:
		return slog.LevelError
	}
}
