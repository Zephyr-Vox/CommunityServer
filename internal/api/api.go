// Package api defines the uniform Protocol v2 response envelopes, global
// semantic <domain>.<reason> error codes, keyset pagination envelope, and the
// central Echo error handler for every HTTP endpoint:
//
//	Success: {"code": "ok", "data": {...}}
//	Failure: {"code": "<domain>.<reason>", "message": "...", "retryable": false, "details": ...}
//
// 204 No Content responses carry no body and are not wrapped.
package api

import "github.com/labstack/echo/v5"

// CodeOK is the success code of every Protocol v2 success envelope.
const CodeOK = "ok"

// SuccessEnvelope is the disjoint wire body of every 200/201 JSON response.
type SuccessEnvelope struct {
	Code string `json:"code"`
	Data any    `json:"data"`
}

// ErrorEnvelope is the disjoint wire body of every 4xx/5xx JSON error response.
// Details is omitted when absent (never serialized as null).
type ErrorEnvelope struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
	Details   any    `json:"details,omitempty"`
}

// Page is the uniform keyset-paginated list payload returned by every list
// endpoint. Items is normalized to an empty JSON array when nil so clients
// never observe null collections; NextCursor is null on the final page.
type Page[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
	Total      int64   `json:"total"`
}

// NewPage builds a Page with a guaranteed non-nil items slice. An empty
// nextCursor renders as JSON null.
func NewPage[T any](items []T, nextCursor string, total int64) Page[T] {
	if items == nil {
		items = []T{}
	}
	var cursor *string
	if nextCursor != "" {
		c := nextCursor
		cursor = &c
	}
	return Page[T]{
		Items:      items,
		NextCursor: cursor,
		Total:      total,
	}
}

// OK writes a Protocol v2 success envelope. The HTTP status is supplied by the
// caller so 200 and 201 share the exact same body layout.
func OK(c *echo.Context, status int, data any) error {
	return c.JSON(status, SuccessEnvelope{Code: CodeOK, Data: data})
}

// NoContent writes an empty response. 204 has no body, so there is nothing to
// wrap.
func NoContent(c *echo.Context, status int) error {
	return c.NoContent(status)
}
