package api

// Error is a structured Protocol v1 business or transport error. It carries the
// HTTP status for transport semantics, the global <domain>.<reason> code,
// whether the client may safely retry, optional structured details, and an
// optional Retry-After delay in seconds.
type Error struct {
	Code       string
	HTTPCode   int
	Message    string
	Retryable  bool
	Data       any
	RetryAfter int
	err        error
}

// NewError returns a non-retryable Error with the given global code, HTTP
// status, and client-facing message.
func NewError(code string, httpCode int, message string) *Error {
	return &Error{Code: code, HTTPCode: httpCode, Message: message}
}

// NewRetryableError returns a retryable Error with an optional Retry-After
// duration in seconds (0 omits the header).
func NewRetryableError(code string, httpCode int, message string, retryAfterSeconds int) *Error {
	return &Error{
		Code:       code,
		HTTPCode:   httpCode,
		Message:    message,
		Retryable:  true,
		RetryAfter: retryAfterSeconds,
	}
}

// WithData attaches optional structured error details and returns the error.
func (e *Error) WithData(data any) *Error {
	e.Data = data
	return e
}

// WithRetryable sets the retryable hint and returns the error.
func (e *Error) WithRetryable(retryable bool) *Error {
	e.Retryable = retryable
	return e
}

// WithRetryAfter sets the Retry-After header duration in seconds and returns
// the error.
func (e *Error) WithRetryAfter(seconds int) *Error {
	e.RetryAfter = seconds
	return e
}

// Error returns the client message, appending an underlying cause when present.
func (e *Error) Error() string {
	if e.err != nil {
		return e.Message + ": " + e.err.Error()
	}
	return e.Message
}

// Unwrap exposes the underlying cause, if any.
func (e *Error) Unwrap() error {
	return e.err
}

// StatusCode implements echo.HTTPStatusCoder.
func (e *Error) StatusCode() int {
	return e.HTTPCode
}

// FieldErrors is implemented by validation errors that carry one message per
// request field; the central error handler folds them into data.fields.
type FieldErrors interface {
	Fields() map[string]string
}
