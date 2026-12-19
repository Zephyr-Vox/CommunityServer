package realtime

import (
	"encoding/json"
)

// NewHTTPCommandIdentity encodes one already-validated mutation DTO for the
// durable request identity. DurableIdempotency canonicalizes the JSON before it
// signs or compares the identity.
func NewHTTPCommandIdentity(principalID int64, method, route string, pathIDs, preconditions []CanonicalField, dto any) (HTTPCommandIdentity, error) {
	raw, err := json.Marshal(dto)
	if err != nil {
		return HTTPCommandIdentity{}, err
	}
	return HTTPCommandIdentity{
		PrincipalID:         principalID,
		Method:              method,
		RouteTemplate:       route,
		PathIDs:             pathIDs,
		CanonicalDTO:        raw,
		PreconditionHeaders: preconditions,
	}, nil
}

// CanonicalSuccessBody encodes the Protocol v2 disjoint success JSON envelope
// in canonical key order before a durable command commits it with its mutation.
func CanonicalSuccessBody(data any) (json.RawMessage, error) {
	body, err := json.Marshal(struct {
		Code string `json:"code"`
		Data any    `json:"data"`
	}{Code: "ok", Data: data})
	if err != nil {
		return nil, err
	}
	return canonicalJSONValue(json.RawMessage(body))
}
