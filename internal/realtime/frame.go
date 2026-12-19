package realtime

import (
	"encoding/json"
	"strconv"
)

// ScopeDTO is the uniform Protocol v2 JSON representation of a server, group,
// or channel scope across snapshots, HTTP payloads, and WebSocket frames.
type ScopeDTO struct {
	Kind string `json:"kind"`
	ID   string `json:"id,omitempty"`
}

// ScopeToDTO converts an in-memory Scope into its Protocol v2 JSON DTO.
func ScopeToDTO(scope Scope) ScopeDTO {
	dto := ScopeDTO{Kind: scope.Type}
	if scope.ID != 0 {
		dto.ID = strconv.FormatInt(scope.ID, 10)
	}
	return dto
}

// WSFrame is the fixed 5-key Protocol v2 WebSocket envelope used for every
// JSON text frame in both directions.
type WSFrame struct {
	Op   string          `json:"op"`
	ID   string          `json:"id,omitempty"`
	Name string          `json:"name"`
	Meta *WSFrameMeta    `json:"meta,omitempty"`
	Body json.RawMessage `json:"body,omitempty"`
}

// WSFrameMeta carries optional routing, causal ordering, and sync metadata
// outside the payload body so frame headers never collide with entity keys.
type WSFrameMeta struct {
	ServerID    string    `json:"server_id,omitempty"`
	CommandID   string    `json:"command_id,omitempty"`
	StreamEpoch string    `json:"stream_epoch,omitempty"`
	GEID        string    `json:"geid,omitempty"`
	Cursor      string    `json:"cursor,omitempty"`
	Scope       *ScopeDTO `json:"scope,omitempty"`
	CausationID string    `json:"causation_id,omitempty"`
	TS          int64     `json:"ts,omitempty"`
}

// WSErrorBody is the uniform body of every op:"err" WebSocket reply frame.
type WSErrorBody struct {
	Code         string `json:"code"`
	Message      string `json:"message"`
	Retryable    bool   `json:"retryable"`
	RetryAfterMS int64  `json:"retry_after_ms,omitempty"`
	Details      any    `json:"details,omitempty"`
}

// ReplayEventItem is one cursor-free ordered state event embedded inside
// sync.replay.body.events[].
type ReplayEventItem struct {
	Name string          `json:"name"`
	Meta WSFrameMeta     `json:"meta"`
	Body json.RawMessage `json:"body"`
}

// encodeWSFrame serializes one Protocol v2 5-key WebSocket frame.
func encodeWSFrame(op, id, name string, meta *WSFrameMeta, body any) ([]byte, error) {
	var rawBody json.RawMessage
	if body != nil {
		switch typed := body.(type) {
		case json.RawMessage:
			rawBody = typed
		default:
			encodedBody, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			rawBody = encodedBody
		}
	}
	return json.Marshal(WSFrame{
		Op:   op,
		ID:   id,
		Name: name,
		Meta: meta,
		Body: rawBody,
	})
}
