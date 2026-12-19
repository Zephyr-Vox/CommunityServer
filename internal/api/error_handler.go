package api

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/labstack/echo/v5"
)

const defaultRetryAfterSeconds = 5

// NewErrorHandler returns the Echo error handler wired to logger and optional
// infrastructure error mappers. Every error that reaches it is rendered as a
// disjoint Protocol v2 ErrorEnvelope with a global <domain>.<reason> code and
// explicit retryable flag. Unhandled errors are logged with the [api] module
// before answering 500 server.internal_error.
func NewErrorHandler(logger *slog.Logger, mappers ...ErrorMapper) echo.HTTPErrorHandler {
	return func(c *echo.Context, err error) {
		if apiErr, ok := errors.AsType[*Error](err); ok {
			writeAPIError(c, apiErr)
			return
		}
		if valErr, ok := errors.AsType[*ValidationError](err); ok {
			_ = c.JSON(http.StatusBadRequest, ErrorEnvelope{
				Code:      CodeInvalidParameters,
				Message:   valErr.Error(),
				Retryable: false,
				Details:   map[string]any{"fields": valErr.Fields},
			})
			return
		}
		if fieldErr, ok := err.(FieldErrors); ok {
			_ = c.JSON(http.StatusBadRequest, ErrorEnvelope{
				Code:      CodeInvalidParameters,
				Message:   MessageInvalidRequest,
				Retryable: false,
				Details:   map[string]any{"fields": fieldErr.Fields()},
			})
			return
		}
		for _, mapper := range mappers {
			if mapper == nil {
				continue
			}
			if mapped := mapper(err); mapped != nil {
				writeAPIError(c, mapped)
				return
			}
		}

		var sc echo.HTTPStatusCoder
		if errors.As(err, &sc) {
			status := sc.StatusCode()
			if status != 0 {
				message := http.StatusText(status)
				if httpErr, ok := errors.AsType[*echo.HTTPError](err); ok && httpErr.Message != "" {
					message = httpErr.Message
				}
				code, retryable := statusErrorMeta(status)
				if retryable && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) && c.Response().Header().Get("Retry-After") == "" {
					c.Response().Header().Set("Retry-After", strconv.Itoa(defaultRetryAfterSeconds))
				}
				_ = c.JSON(status, ErrorEnvelope{
					Code:      code,
					Message:   message,
					Retryable: retryable,
				})
				return
			}
		}

		logger.With("module", "api").Error("unhandled error: " + err.Error())
		_ = c.JSON(http.StatusInternalServerError, ErrorEnvelope{
			Code:      CodeInternal,
			Message:   http.StatusText(http.StatusInternalServerError),
			Retryable: false,
		})
	}
}

// writeAPIError writes one structured ErrorEnvelope and sets Retry-After when
// requested by the error.
func writeAPIError(c *echo.Context, apiErr *Error) {
	if apiErr.RetryAfter > 0 && c.Response().Header().Get("Retry-After") == "" {
		c.Response().Header().Set("Retry-After", strconv.Itoa(apiErr.RetryAfter))
	}
	_ = c.JSON(apiErr.HTTPCode, ErrorEnvelope{
		Code:      apiErr.Code,
		Message:   apiErr.Message,
		Retryable: apiErr.Retryable,
		Details:   apiErr.Details,
	})
}

// statusErrorMeta maps a generic HTTP status to its Protocol v2 global error
// code and retryability flag. Business 409 conflicts must always return an
// explicit *Error so generic 409 never misreports request.idempotency_mismatch.
func statusErrorMeta(status int) (string, bool) {
	switch status {
	case http.StatusBadRequest:
		return CodeInvalidParameters, false
	case http.StatusUnauthorized:
		return CodeUnauthorized, false
	case http.StatusForbidden:
		return CodeForbidden, false
	case http.StatusNotFound:
		return CodeNotFound, false
	case http.StatusMethodNotAllowed:
		return CodeMethodNotAllowed, false
	case http.StatusPreconditionFailed:
		return CodePreconditionFailed, false
	case http.StatusRequestEntityTooLarge:
		return CodePayloadTooLarge, false
	case http.StatusUnsupportedMediaType:
		return CodeUnsupportedMedia, false
	case http.StatusPreconditionRequired:
		return CodePreconditionRequired, false
	case http.StatusTooManyRequests:
		return CodeRateLimited, true
	case http.StatusServiceUnavailable:
		return CodeUnavailable, true
	default:
		return CodeInternal, false
	}
}
