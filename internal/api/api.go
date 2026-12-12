// Package api defines the uniform Protocol v1 response envelope, global
// semantic <domain>.<error> codes, pagination envelope, and the central Echo
// error handler for every HTTP endpoint:
//
//	Success: {"code": "ok", "message": "", "data": {...}}
//	Failure: {"code": "<domain>.<reason>", "message": "...", "retryable": false, "data": ...}
//
// 204 No Content responses carry no body and are not wrapped.
package api

import "github.com/labstack/echo/v5"

// CodeOK is the success code of every Protocol v1 envelope.
const CodeOK = "ok"

// Envelope is the wire body of every JSON response. Retryable is omitted on
// success envelopes and always explicitly serialized on error envelopes.
type Envelope struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable *bool  `json:"retryable,omitempty"`
	Data      any    `json:"data"`
}

// Page is the uniform paginated list payload returned by every list endpoint.
// Items is normalized to an empty JSON array when nil so clients never observe
// null collections.
type Page[T any] struct {
	Items  []T   `json:"items"`
	Limit  int64 `json:"limit"`
	Offset int64 `json:"offset"`
	Total  int64 `json:"total"`
}

// NewPage builds a Page with a guaranteed non-nil items slice.
func NewPage[T any](items []T, limit, offset, total int64) Page[T] {
	if items == nil {
		items = []T{}
	}
	return Page[T]{
		Items:  items,
		Limit:  limit,
		Offset: offset,
		Total:  total,
	}
}

// OK writes a success envelope. The HTTP status is supplied by the caller so
// 200/201 can differ while the body stays uniform.
func OK(c *echo.Context, status int, data any) error {
	return c.JSON(status, Envelope{Code: CodeOK, Message: "", Data: data})
}

// NoContent writes an empty response. 204 has no body, so there is nothing
// to wrap.
func NoContent(c *echo.Context, status int) error {
	return c.NoContent(status)
}
