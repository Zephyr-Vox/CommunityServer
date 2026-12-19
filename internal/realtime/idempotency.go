package realtime

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"regexp"
	"sort"
	"strings"

	"zephyr.vox/server/ce/internal/store"
)

// idempotencyKeyPattern matches the portable key grammar used by HTTP and WS
// command adapters.
var idempotencyKeyPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// installationIdentityPattern matches the persisted 128-bit installation ID.
var installationIdentityPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// activationCodeHashPattern matches the digest used in first-owner bootstrap.
var activationCodeHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

var (
	// ErrInvalidIdempotencyKey is returned when a client retry key does not use
	// the protocol's fixed portable token grammar.
	ErrInvalidIdempotencyKey = errors.New("realtime: invalid idempotency key")
	// ErrInvalidRequestIdentity is returned when a command identity cannot be
	// normalized into the authenticated retry contract.
	ErrInvalidRequestIdentity = errors.New("realtime: invalid request identity")
	// ErrIdempotencyMismatch is returned when a retry key belongs to a different
	// canonical request identity than the completed or in-flight command.
	ErrIdempotencyMismatch = errors.New("realtime: idempotency key reused with different request")
	// ErrInvalidCommandResult is returned when a canonical replay result lacks a
	// valid status, JSON body, or safe resource header value.
	ErrInvalidCommandResult = errors.New("realtime: invalid command result")
)

// IdempotencyKeyValid reports whether key satisfies the HTTP retry key grammar.
func IdempotencyKeyValid(key string) bool {
	return idempotencyKeyPattern.MatchString(key)
}

// CanonicalField is one named path ID or concurrency precondition included in
// a command identity.
type CanonicalField struct {
	Name  string
	Value string
}

// HTTPCommandIdentity is the complete stable identity of one sequenced HTTP
// mutation.
type HTTPCommandIdentity struct {
	PrincipalID         int64
	Method              string
	RouteTemplate       string
	PathIDs             []CanonicalField
	CanonicalDTO        json.RawMessage
	PreconditionHeaders []CanonicalField
}

// InstallationCommandIdentity is the stable identity of first-owner activation.
type InstallationCommandIdentity struct {
	InstallationID     string
	ActivationCodeHash string
	Method             string
	RouteTemplate      string
	CanonicalDTO       json.RawMessage
}

// RegistrationCommandIdentity is the stable identity of unauthenticated user
// registration.
type RegistrationCommandIdentity struct {
	InstallationID string
	Method         string
	RouteTemplate  string
	CanonicalDTO   json.RawMessage
}

// RequestIdentitySigner computes the HMAC of canonical request identities.
type RequestIdentitySigner struct {
	key []byte
}

// NewRequestIdentitySigner creates an identity signer from key (>= 32 bytes).
func NewRequestIdentitySigner(key []byte) (*RequestIdentitySigner, error) {
	if len(key) < sha256.Size {
		return nil, ErrInvalidRequestIdentity
	}
	return &RequestIdentitySigner{key: append([]byte(nil), key...)}, nil
}

// Sum returns the lowercase hexadecimal HMAC-SHA-256 of identity.
func (s *RequestIdentitySigner) Sum(identity HTTPCommandIdentity) (string, error) {
	if s == nil || len(s.key) < sha256.Size {
		return "", ErrInvalidRequestIdentity
	}
	canonical, err := canonicalHTTPCommandIdentity(identity)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// DurableIdempotency provides process-restart-safe completed HTTP command
// lookup and persistence.
type DurableIdempotency struct {
	stores *store.Stores
	signer *RequestIdentitySigner
}

// DurableActivationIdempotency provides restart-safe deduplication for
// first-owner activation.
type DurableActivationIdempotency struct {
	stores *store.Stores
	signer *RequestIdentitySigner
}

// DurableRegistrationIdempotency provides restart-safe deduplication for
// public local registration.
type DurableRegistrationIdempotency struct {
	stores *store.Stores
	signer *RequestIdentitySigner
}

// ActivationCommandResult is the non-secret canonical record stored for a
// bootstrap activation. Plaintext tokens are never persisted; Body stores the
// non-secret user reference used to re-issue a fresh login session on replay.
type ActivationCommandResult struct {
	CommandID int64
	Status    int
	Body      json.RawMessage
	Headers   store.IdempotencyHeaders
}

// ActivationReplay is the stored non-secret activation reference recovered on replay.
type ActivationReplay struct {
	CommandID int64
	Status    int
	Body      json.RawMessage
	Headers   store.IdempotencyHeaders
}

// DurableReplay is the canonical HTTP response reconstructed from a completed
// durable command.
type DurableReplay struct {
	CommandID int64
	Status    int
	Body      json.RawMessage
	Headers   store.IdempotencyHeaders
}

// IdempotencyMismatchReplay returns the fixed Protocol v2 disjoint error
// envelope emitted on key reuse mismatch.
func IdempotencyMismatchReplay() DurableReplay {
	return DurableReplay{
		Status: 409,
		Body:   json.RawMessage(`{"code":"request.idempotency_mismatch","message":"idempotency key reused with different request","retryable":false}`),
	}
}

// CanonicalCommandResult is the completed HTTP response stored or replayed by
// durable idempotency.
type CanonicalCommandResult struct {
	CommandID int64
	Status    int
	Body      json.RawMessage
	Headers   store.IdempotencyHeaders
}

// NewDurableIdempotency creates durable retry support over stores and signer.
func NewDurableIdempotency(stores *store.Stores, signer *RequestIdentitySigner) (*DurableIdempotency, error) {
	if stores == nil || stores.Idempotency == nil || signer == nil {
		return nil, ErrInvalidRequestIdentity
	}
	return &DurableIdempotency{stores: stores, signer: signer}, nil
}

// NewDurableActivationIdempotency creates retry support for first-owner activation.
func NewDurableActivationIdempotency(stores *store.Stores, signer *RequestIdentitySigner) (*DurableActivationIdempotency, error) {
	if stores == nil || stores.ActivationIdempotency == nil || signer == nil {
		return nil, ErrInvalidRequestIdentity
	}
	return &DurableActivationIdempotency{stores: stores, signer: signer}, nil
}

// NewDurableRegistrationIdempotency creates installation-scoped retry support
// for public local registration.
func NewDurableRegistrationIdempotency(stores *store.Stores, signer *RequestIdentitySigner) (*DurableRegistrationIdempotency, error) {
	if stores == nil || stores.RegistrationIdempotency == nil || signer == nil {
		return nil, ErrInvalidRequestIdentity
	}
	return &DurableRegistrationIdempotency{stores: stores, signer: signer}, nil
}

// Lookup returns a completed matching activation record or found=false.
func (d *DurableActivationIdempotency) Lookup(ctx context.Context, identity InstallationCommandIdentity, idempotencyKey string) (replay ActivationReplay, found bool, err error) {
	if d == nil || !IdempotencyKeyValid(idempotencyKey) {
		return ActivationReplay{}, false, ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.SumInstallation(identity)
	if err != nil {
		return ActivationReplay{}, false, err
	}
	record, err := d.stores.ActivationIdempotency.Lookup(ctx, identity.InstallationID, idempotencyKey)
	if errors.Is(err, store.ErrNotFound) {
		return ActivationReplay{}, false, nil
	}
	if err != nil {
		return ActivationReplay{}, false, err
	}
	if !equalHexDigest(record.ActivationCodeHash, identity.ActivationCodeHash) || !equalHexDigest(record.RequestHMAC, requestHMAC) {
		return ActivationReplay{}, true, ErrIdempotencyMismatch
	}
	result, err := canonicalizeActivationCommandResult(ActivationCommandResult{
		CommandID: record.CommandID,
		Status:    int(record.Status),
		Body:      record.ResultBody,
		Headers:   record.Headers,
	})
	if err != nil {
		return ActivationReplay{}, true, err
	}
	return ActivationReplay{
		CommandID: result.CommandID,
		Status:    result.Status,
		Body:      append(json.RawMessage(nil), result.Body...),
		Headers:   result.Headers,
	}, true, nil
}

// Admit reserves a shared durable retry slot in the activation transaction.
func (d *DurableActivationIdempotency) Admit(ctx context.Context, txStores *store.Stores) error {
	if d == nil || txStores == nil || txStores.ActivationIdempotency == nil {
		return ErrInvalidRequestIdentity
	}
	return txStores.ActivationIdempotency.Admit(ctx)
}

// Save persists one activation record in the transaction that creates the first owner.
func (d *DurableActivationIdempotency) Save(ctx context.Context, txStores *store.Stores, identity InstallationCommandIdentity, idempotencyKey string, result ActivationCommandResult) error {
	if d == nil || txStores == nil || txStores.ActivationIdempotency == nil || !IdempotencyKeyValid(idempotencyKey) {
		return ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.SumInstallation(identity)
	if err != nil {
		return err
	}
	result, err = canonicalizeActivationCommandResult(result)
	if err != nil {
		return err
	}
	return txStores.ActivationIdempotency.Save(ctx, store.ActivationIdempotencyRecord{
		InstallationID:     identity.InstallationID,
		IdempotencyKey:     idempotencyKey,
		ActivationCodeHash: identity.ActivationCodeHash,
		RequestHMAC:        requestHMAC,
		CommandID:          result.CommandID,
		Status:             int64(result.Status),
		ResultBody:         result.Body,
		Headers:            result.Headers,
	})
}

// Lookup returns a completed matching registration record or found=false.
func (d *DurableRegistrationIdempotency) Lookup(ctx context.Context, identity RegistrationCommandIdentity, idempotencyKey string) (DurableReplay, bool, error) {
	if d == nil || !IdempotencyKeyValid(idempotencyKey) {
		return DurableReplay{}, false, ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.SumRegistration(identity)
	if err != nil {
		return DurableReplay{}, false, err
	}
	record, err := d.stores.RegistrationIdempotency.Lookup(ctx, identity.InstallationID, idempotencyKey)
	if errors.Is(err, store.ErrNotFound) {
		return DurableReplay{}, false, nil
	}
	if err != nil {
		return DurableReplay{}, false, err
	}
	if !equalRequestHMAC(record.RequestHMAC, requestHMAC) {
		return DurableReplay{}, true, ErrIdempotencyMismatch
	}
	result, err := canonicalCommandResultFromRegistrationRecord(*record)
	if err != nil {
		return DurableReplay{}, true, err
	}
	return DurableReplay{
		CommandID: result.CommandID,
		Status:    result.Status,
		Body:      append(json.RawMessage(nil), result.Body...),
		Headers:   result.Headers,
	}, true, nil
}

// Admit reserves a shared durable retry slot in the registration transaction.
func (d *DurableRegistrationIdempotency) Admit(ctx context.Context, txStores *store.Stores) error {
	if d == nil || txStores == nil || txStores.RegistrationIdempotency == nil {
		return ErrInvalidRequestIdentity
	}
	return txStores.RegistrationIdempotency.Admit(ctx)
}

// Save persists one registration record in the same transaction as account creation.
func (d *DurableRegistrationIdempotency) Save(ctx context.Context, txStores *store.Stores, identity RegistrationCommandIdentity, idempotencyKey string, result CanonicalCommandResult) error {
	if d == nil || txStores == nil || txStores.RegistrationIdempotency == nil || !IdempotencyKeyValid(idempotencyKey) {
		return ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.SumRegistration(identity)
	if err != nil {
		return err
	}
	result, err = canonicalizeCommandResult(result)
	if err != nil {
		return err
	}
	return txStores.RegistrationIdempotency.Save(ctx, store.RegistrationIdempotencyRecord{
		InstallationID: identity.InstallationID,
		IdempotencyKey: idempotencyKey,
		RequestHMAC:    requestHMAC,
		CommandID:      result.CommandID,
		Status:         int64(result.Status),
		ResultBody:     result.Body,
		Headers:        result.Headers,
	})
}

// Lookup returns a completed matching retry result or found=false.
func (d *DurableIdempotency) Lookup(ctx context.Context, identity HTTPCommandIdentity, idempotencyKey string) (replay DurableReplay, found bool, err error) {
	if d == nil || !IdempotencyKeyValid(idempotencyKey) {
		return DurableReplay{}, false, ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.Sum(identity)
	if err != nil {
		return DurableReplay{}, false, err
	}
	record, err := d.stores.Idempotency.Lookup(ctx, identity.PrincipalID, idempotencyKey)
	if errors.Is(err, store.ErrNotFound) {
		return DurableReplay{}, false, nil
	}
	if err != nil {
		return DurableReplay{}, false, err
	}
	if record.Endpoint != commandEndpoint(identity) || !equalRequestHMAC(record.RequestHMAC, requestHMAC) {
		return DurableReplay{}, true, ErrIdempotencyMismatch
	}
	result, err := canonicalCommandResultFromRecord(*record)
	if err != nil {
		return DurableReplay{}, true, err
	}
	return DurableReplay{
		CommandID: result.CommandID,
		Status:    result.Status,
		Body:      append(json.RawMessage(nil), result.Body...),
		Headers:   result.Headers,
	}, true, nil
}

// Save persists a completed result using txStores after Admit has reserved its
// capacity.
func (d *DurableIdempotency) Save(ctx context.Context, txStores *store.Stores, identity HTTPCommandIdentity, idempotencyKey string, result CanonicalCommandResult) error {
	if d == nil || txStores == nil || txStores.Idempotency == nil || !IdempotencyKeyValid(idempotencyKey) {
		return ErrInvalidRequestIdentity
	}
	requestHMAC, err := d.signer.Sum(identity)
	if err != nil {
		return err
	}
	result, err = canonicalizeCommandResult(result)
	if err != nil {
		return err
	}
	return txStores.Idempotency.Save(ctx, store.CommandIdempotencyRecord{
		PrincipalID:    identity.PrincipalID,
		IdempotencyKey: idempotencyKey,
		Endpoint:       commandEndpoint(identity),
		RequestHMAC:    requestHMAC,
		CommandID:      result.CommandID,
		Status:         int64(result.Status),
		ResultBody:     result.Body,
		Headers:        result.Headers,
	})
}

// Admit reserves one durable retry slot in txStores before a mutation begins.
func (d *DurableIdempotency) Admit(ctx context.Context, txStores *store.Stores) error {
	if d == nil || txStores == nil || txStores.Idempotency == nil {
		return ErrInvalidRequestIdentity
	}
	return txStores.Idempotency.Admit(ctx)
}

func canonicalCommandResultFromRecord(record store.CommandIdempotencyRecord) (CanonicalCommandResult, error) {
	return canonicalizeCommandResult(CanonicalCommandResult{
		CommandID: record.CommandID,
		Status:    int(record.Status),
		Body:      record.ResultBody,
		Headers:   record.Headers,
	})
}

func canonicalCommandResultFromRegistrationRecord(record store.RegistrationIdempotencyRecord) (CanonicalCommandResult, error) {
	return canonicalizeCommandResult(CanonicalCommandResult{
		CommandID: record.CommandID,
		Status:    int(record.Status),
		Body:      record.ResultBody,
		Headers:   record.Headers,
	})
}

func canonicalizeCommandResult(result CanonicalCommandResult) (CanonicalCommandResult, error) {
	if result.CommandID <= 0 || result.Status < 100 || result.Status > 599 || invalidResourceHeaders(result.Headers) {
		return CanonicalCommandResult{}, ErrInvalidCommandResult
	}
	if result.Status == 204 && len(result.Body) == 0 {
		result.Body = json.RawMessage("null")
	}
	body, err := canonicalJSONValue(result.Body)
	if err != nil {
		return CanonicalCommandResult{}, ErrInvalidCommandResult
	}
	result.Body = body
	return result, nil
}

func canonicalHTTPCommandIdentity(identity HTTPCommandIdentity) ([]byte, error) {
	if identity.PrincipalID <= 0 || identity.Method == "" || identity.Method != strings.ToUpper(identity.Method) || identity.RouteTemplate == "" || len(identity.RouteTemplate) > 256 || hasControlCharacters(identity.RouteTemplate) {
		return nil, ErrInvalidRequestIdentity
	}
	dto, err := canonicalJSONValue(identity.CanonicalDTO)
	if err != nil {
		return nil, ErrInvalidRequestIdentity
	}
	pathIDs, err := canonicalFields(identity.PathIDs)
	if err != nil {
		return nil, err
	}
	preconditions, err := canonicalPreconditionHeaders(identity.PreconditionHeaders)
	if err != nil {
		return nil, err
	}
	var builder strings.Builder
	appendIdentityPart(&builder, "principal", fmt.Sprintf("%d", identity.PrincipalID))
	appendIdentityPart(&builder, "method", identity.Method)
	appendIdentityPart(&builder, "route", identity.RouteTemplate)
	for _, field := range pathIDs {
		appendIdentityPart(&builder, "path:"+field.Name, field.Value)
	}
	appendIdentityPart(&builder, "dto", string(dto))
	for _, field := range preconditions {
		appendIdentityPart(&builder, "precondition:"+field.Name, field.Value)
	}
	return []byte(builder.String()), nil
}

func canonicalInstallationCommandIdentity(identity InstallationCommandIdentity) ([]byte, error) {
	if !installationIdentityPattern.MatchString(identity.InstallationID) || !activationCodeHashPattern.MatchString(identity.ActivationCodeHash) || identity.Method == "" || identity.Method != strings.ToUpper(identity.Method) || identity.RouteTemplate == "" || len(identity.RouteTemplate) > 256 || hasControlCharacters(identity.RouteTemplate) {
		return nil, ErrInvalidRequestIdentity
	}
	dto, err := canonicalJSONValue(identity.CanonicalDTO)
	if err != nil {
		return nil, ErrInvalidRequestIdentity
	}
	var builder strings.Builder
	appendIdentityPart(&builder, "installation", identity.InstallationID)
	appendIdentityPart(&builder, "activation_code_hash", identity.ActivationCodeHash)
	appendIdentityPart(&builder, "method", identity.Method)
	appendIdentityPart(&builder, "route", identity.RouteTemplate)
	appendIdentityPart(&builder, "dto", string(dto))
	return []byte(builder.String()), nil
}

func canonicalRegistrationCommandIdentity(identity RegistrationCommandIdentity) ([]byte, error) {
	if !installationIdentityPattern.MatchString(identity.InstallationID) || identity.Method == "" || identity.Method != strings.ToUpper(identity.Method) || identity.RouteTemplate == "" || len(identity.RouteTemplate) > 256 || hasControlCharacters(identity.RouteTemplate) {
		return nil, ErrInvalidRequestIdentity
	}
	dto, err := canonicalJSONValue(identity.CanonicalDTO)
	if err != nil {
		return nil, ErrInvalidRequestIdentity
	}
	var builder strings.Builder
	appendIdentityPart(&builder, "installation", identity.InstallationID)
	appendIdentityPart(&builder, "method", identity.Method)
	appendIdentityPart(&builder, "route", identity.RouteTemplate)
	appendIdentityPart(&builder, "dto", string(dto))
	return []byte(builder.String()), nil
}

// SumInstallation returns the HMAC of an installation-scoped activation identity.
func (s *RequestIdentitySigner) SumInstallation(identity InstallationCommandIdentity) (string, error) {
	if s == nil || len(s.key) < sha256.Size {
		return "", ErrInvalidRequestIdentity
	}
	canonical, err := canonicalInstallationCommandIdentity(identity)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// SumRegistration returns the HMAC of an installation-scoped registration identity.
func (s *RequestIdentitySigner) SumRegistration(identity RegistrationCommandIdentity) (string, error) {
	if s == nil || len(s.key) < sha256.Size {
		return "", ErrInvalidRequestIdentity
	}
	canonical, err := canonicalRegistrationCommandIdentity(identity)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, s.key)
	_, _ = mac.Write(canonical)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func canonicalizeActivationCommandResult(result ActivationCommandResult) (ActivationCommandResult, error) {
	if result.CommandID <= 0 || result.Status < 100 || result.Status > 599 || invalidResourceHeaders(result.Headers) {
		return ActivationCommandResult{}, ErrInvalidCommandResult
	}
	if result.Status == 204 && len(result.Body) == 0 {
		result.Body = json.RawMessage("null")
	}
	body, err := canonicalJSONValue(result.Body)
	if err != nil {
		return ActivationCommandResult{}, ErrInvalidCommandResult
	}
	result.Body = body
	return result, nil
}

func canonicalFields(fields []CanonicalField) ([]CanonicalField, error) {
	cloned := append([]CanonicalField(nil), fields...)
	for _, field := range cloned {
		if field.Name == "" || hasControlCharacters(field.Name) || hasControlCharacters(field.Value) {
			return nil, ErrInvalidRequestIdentity
		}
	}
	sort.Slice(cloned, func(i, j int) bool {
		if cloned[i].Name != cloned[j].Name {
			return cloned[i].Name < cloned[j].Name
		}
		return cloned[i].Value < cloned[j].Value
	})
	for i := 1; i < len(cloned); i++ {
		if cloned[i-1].Name == cloned[i].Name {
			return nil, ErrInvalidRequestIdentity
		}
	}
	return cloned, nil
}

func canonicalPreconditionHeaders(headers []CanonicalField) ([]CanonicalField, error) {
	canonical := append([]CanonicalField(nil), headers...)
	for i := range canonical {
		if !validHTTPHeaderName(canonical[i].Name) {
			return nil, ErrInvalidRequestIdentity
		}
		canonical[i].Name = textproto.CanonicalMIMEHeaderKey(canonical[i].Name)
	}
	return canonicalFields(canonical)
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, character := range name {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || strings.ContainsRune("!#$%&'*+-.^_`|~", character) {
			continue
		}
		return false
	}
	return true
}

func appendIdentityPart(builder *strings.Builder, name, value string) {
	fmt.Fprintf(builder, "%d:%s=%d:%s\n", len(name), name, len(value), value)
}

func canonicalJSONValue(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidRequestIdentity
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(encoded), nil
}

// CanonicalJSON normalizes one JSON value with stable object key order.
func CanonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	return canonicalJSONValue(raw)
}

func commandEndpoint(identity HTTPCommandIdentity) string {
	return identity.Method + " " + identity.RouteTemplate
}

func equalRequestHMAC(left, right string) bool {
	return equalHexDigest(left, right)
}

func equalHexDigest(left, right string) bool {
	leftBytes, leftErr := hex.DecodeString(left)
	rightBytes, rightErr := hex.DecodeString(right)
	return leftErr == nil && rightErr == nil && hmac.Equal(leftBytes, rightBytes)
}

func invalidResourceHeaders(headers store.IdempotencyHeaders) bool {
	return hasControlCharacters(headers.ETag) || hasControlCharacters(headers.Location) || hasControlCharacters(headers.CacheControl) || hasControlCharacters(headers.Pragma)
}

func hasControlCharacters(value string) bool {
	return strings.ContainsAny(value, "\r\n")
}
