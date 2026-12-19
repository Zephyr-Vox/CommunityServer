package realtime

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"

	"golang.org/x/crypto/hkdf"
)

var (
	// ErrInvalidCursor is returned when a cursor is malformed or its signature
	// does not authenticate its payload.
	ErrInvalidCursor = errors.New("realtime: invalid cursor")
	// ErrCursorPrincipal is returned when an otherwise valid cursor belongs to
	// another authenticated user.
	ErrCursorPrincipal = errors.New("realtime: cursor principal mismatch")
	// ErrCursorServer is returned when an otherwise valid cursor belongs to a
	// different server/tenant identifier.
	ErrCursorServer = errors.New("realtime: cursor server mismatch")
	// ErrCursorEpoch is returned when an otherwise valid cursor belongs to a
	// different process stream epoch.
	ErrCursorEpoch = errors.New("realtime: cursor stream epoch mismatch")
	// ErrCursorSchema is returned when a cursor uses an unsupported snapshot
	// schema version.
	ErrCursorSchema = errors.New("realtime: cursor schema mismatch")
)

const (
	// SnapshotSchemaVersion is bound into every Protocol v2 cursor so
	// incompatible snapshot DTO changes force a full resynchronization.
	SnapshotSchemaVersion uint16 = 2
	cursorKeyBytes        int    = 32
	cursorHKDFInfo               = "zephyrvox-state-cursor-v2"
)

// Cursor contains the authenticated state checkpoint, server identity, and
// visibility epoch recovered from an opaque cursor.
type Cursor struct {
	ServerID        string
	Checkpoint      Checkpoint
	VisibilityEpoch uint64
	SchemaVersion   uint16
}

type cursorPayload struct {
	UserID          string `json:"u"`
	ServerID        string `json:"t"`
	StreamEpoch     string `json:"e"`
	GEID            string `json:"g"`
	VisibilityEpoch string `json:"v"`
	SchemaVersion   uint16 `json:"s"`
}

// CursorSigner issues and validates Protocol v2 HMAC-authenticated state
// cursors bound to userID, serverID, streamEpoch, GEID, and visibilityEpoch.
type CursorSigner struct {
	serverID    string
	streamEpoch string
	key         []byte
}

// NewCursorSigner creates a signer with a fresh random 256-bit process key.
func NewCursorSigner(serverID, streamEpoch string) (*CursorSigner, error) {
	key := make([]byte, cursorKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("realtime: generate cursor key: %w", err)
	}
	return NewCursorSignerWithKey(serverID, streamEpoch, key)
}

// NewCursorSignerFromSecret derives a deterministic 256-bit cursor signing key
// from secret via HKDF-SHA256 with Protocol v2 domain separation so restarts
// authenticate old-epoch cursors and report epoch_changed cleanly.
func NewCursorSignerFromSecret(serverID, streamEpoch string, secret []byte) (*CursorSigner, error) {
	if len(secret) == 0 {
		return nil, errors.New("realtime: cursor secret must not be empty")
	}
	reader := hkdf.New(sha256.New, secret, nil, []byte(cursorHKDFInfo))
	key := make([]byte, cursorKeyBytes)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("realtime: derive cursor key: %w", err)
	}
	return NewCursorSignerWithKey(serverID, streamEpoch, key)
}

// NewCursorSignerWithKey creates a signer bound to serverID, streamEpoch, and key.
func NewCursorSignerWithKey(serverID, streamEpoch string, key []byte) (*CursorSigner, error) {
	if !validServerID(serverID) {
		return nil, errors.New("realtime: invalid server id")
	}
	if err := validateStreamEpoch(streamEpoch); err != nil {
		return nil, err
	}
	if len(key) != cursorKeyBytes {
		return nil, errors.New("realtime: cursor key must be 32 bytes")
	}
	return &CursorSigner{
		serverID:    serverID,
		streamEpoch: streamEpoch,
		key:         append([]byte(nil), key...),
	}, nil
}

// ServerID returns the server identifier bound into every issued cursor.
func (s *CursorSigner) ServerID() string {
	if s == nil {
		return ""
	}
	return s.serverID
}

// StreamEpoch returns the process stream epoch bound into every issued cursor.
func (s *CursorSigner) StreamEpoch() string {
	if s == nil {
		return ""
	}
	return s.streamEpoch
}

// Issue creates a cursor bound to userID, s.serverID, checkpoint, and visibilityEpoch.
func (s *CursorSigner) Issue(userID int64, checkpoint Checkpoint, visibilityEpoch uint64) (string, error) {
	if s == nil || userID <= 0 || checkpoint.StreamEpoch != s.streamEpoch {
		return "", ErrInvalidCursor
	}
	payload, err := json.Marshal(cursorPayload{
		UserID:          strconv.FormatInt(userID, 10),
		ServerID:        s.serverID,
		StreamEpoch:     checkpoint.StreamEpoch,
		GEID:            strconv.FormatUint(checkpoint.GEID, 10),
		VisibilityEpoch: strconv.FormatUint(visibilityEpoch, 10),
		SchemaVersion:   SnapshotSchemaVersion,
	})
	if err != nil {
		return "", fmt.Errorf("realtime: encode cursor: %w", err)
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	signature := mac.Sum(nil)
	token := append(payload, signature...)
	encoded := base64.RawURLEncoding.EncodeToString(token)
	if len(encoded) > MaxStateEventCursorBytes {
		return "", ErrInvalidCursor
	}
	return encoded, nil
}

// Parse validates token for userID and expected serverID and returns its
// authenticated cursor fields.
func (s *CursorSigner) Parse(userID int64, serverID, token string) (Cursor, error) {
	if s == nil {
		return Cursor{}, ErrInvalidCursor
	}
	payload, signature, err := splitCursor(token)
	if err != nil {
		return Cursor{}, err
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(payload)
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return Cursor{}, ErrInvalidCursor
	}
	var decoded cursorPayload
	if err := json.Unmarshal(payload, &decoded); err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	parsedUserID, err := strconv.ParseInt(decoded.UserID, 10, 64)
	if err != nil || parsedUserID <= 0 {
		return Cursor{}, ErrInvalidCursor
	}
	if parsedUserID != userID {
		return Cursor{}, ErrCursorPrincipal
	}
	if decoded.ServerID == "" || decoded.ServerID != serverID || decoded.ServerID != s.serverID {
		return Cursor{}, ErrCursorServer
	}
	if decoded.StreamEpoch != s.streamEpoch {
		return Cursor{}, ErrCursorEpoch
	}
	if decoded.SchemaVersion != SnapshotSchemaVersion {
		return Cursor{}, ErrCursorSchema
	}
	geid, err := strconv.ParseUint(decoded.GEID, 10, 64)
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	visibilityEpoch, err := strconv.ParseUint(decoded.VisibilityEpoch, 10, 64)
	if err != nil {
		return Cursor{}, ErrInvalidCursor
	}
	return Cursor{
		ServerID:        decoded.ServerID,
		Checkpoint:      Checkpoint{StreamEpoch: decoded.StreamEpoch, GEID: geid},
		VisibilityEpoch: visibilityEpoch,
		SchemaVersion:   decoded.SchemaVersion,
	}, nil
}

// validServerID validates the Protocol v2 server_id grammar ^[a-z0-9_-]{1,64}$.
func validServerID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}

// splitCursor decodes one opaque base64url token into its payload and HMAC.
func splitCursor(token string) ([]byte, []byte, error) {
	encoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, nil, ErrInvalidCursor
	}
	if len(encoded) <= sha256.Size {
		return nil, nil, ErrInvalidCursor
	}
	payload := encoded[:len(encoded)-sha256.Size]
	signature := encoded[len(encoded)-sha256.Size:]
	return payload, signature, nil
}
