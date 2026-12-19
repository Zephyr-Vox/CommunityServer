package api

import (
	"encoding/base64"
	"strconv"
	"strings"
)

const (
	// DefaultPageLimit is the default page size for all paginated list endpoints.
	DefaultPageLimit int64 = 50
	// MaxPageLimit is the maximum page size accepted by list endpoints.
	MaxPageLimit int64 = 100
)

// ParseLimit validates the optional "limit" query parameter (1..100, default 50)
// and returns a structured validation error naming "limit" on failure.
func ParseLimit(raw string) (int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultPageLimit, nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v < 1 || v > MaxPageLimit {
		return 0, InvalidField("limit", "must be an integer between 1 and 100")
	}
	return v, nil
}

// EncodeIDCursor encodes a single positive Snowflake ID into an opaque keyset
// pagination cursor.
func EncodeIDCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte("id:" + strconv.FormatInt(id, 10)))
}

// DecodeIDCursor decodes an opaque keyset cursor created by EncodeIDCursor.
// An empty raw string returns (0, false, nil) indicating the first page.
func DecodeIDCursor(raw string) (int64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	s := string(decoded)
	if !strings.HasPrefix(s, "id:") {
		return 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(s, "id:"), 10, 64)
	if err != nil || id <= 0 {
		return 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	return id, true, nil
}

// EncodePositionCursor encodes a composite (position, id) keyset pagination
// cursor used by ordered resources such as groups and channels.
func EncodePositionCursor(position, id int64) string {
	payload := "pos:" + strconv.FormatInt(position, 10) + ":" + strconv.FormatInt(id, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(payload))
}

// DecodePositionCursor decodes a composite (position, id) cursor created by
// EncodePositionCursor. An empty raw string returns (0, 0, false, nil).
func DecodePositionCursor(raw string) (int64, int64, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, 0, false, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return 0, 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	parts := strings.Split(string(decoded), ":")
	if len(parts) != 3 || parts[0] != "pos" {
		return 0, 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	pos, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return 0, 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	id, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || id <= 0 {
		return 0, 0, false, InvalidField("cursor", "must be a valid pagination cursor")
	}
	return pos, id, true, nil
}
