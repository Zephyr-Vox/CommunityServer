package protocol

import (
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// SessionTTL is the overall session timeout before initial UDP traffic or
	// during idle bootstrap. Once valid UDP traffic arrives, LivenessTimeout
	// enforces active keepalive health on every packet.
	SessionTTL = 90 * time.Second

	// LivenessTimeout is the active UDP liveness timeout enforced after the
	// first valid non-BYE UDP packet arrives (matching metadata.voice.liveness_timeout_ms).
	LivenessTimeout = 20 * time.Second

	// PurgeInterval is the background expiry sweep period. A 5-second cadence
	// ensures sessions expiring at LivenessTimeout (20s) are reclaimed promptly.
	PurgeInterval = 5 * time.Second

	// pathAmplificationFactor bounds bytes transmitted to an unvalidated UDP
	// candidate address to 3x the bytes received from that address, preventing
	// UDP reflection amplification (RFC 9000 §8.1).
	pathAmplificationFactor = 3
	// pathChallengeCooldown bounds re-transmission of PATH_CHALLENGE to the
	// same unvalidated candidate address while waiting for PATH_RESPONSE.
	pathChallengeCooldown = 200 * time.Millisecond
	// pathRTTProbeInterval bounds how often a validated session emits a
	// periodic PATH_CHALLENGE (purpose=1) to refresh voice.stats RTT telemetry.
	pathRTTProbeInterval = 10 * time.Second
	// pathPendingTimeout clears an unanswered RTT probe so a single lost probe
	// cannot freeze periodic RTT measurement permanently.
	pathPendingTimeout = 10 * time.Second
)

var (
	// ErrSequenceExhausted is returned when a session's s2c send sequence
	// reached math.MaxUint64. The sequence must never wrap: a reused seq
	// would reuse a GCM nonce under the same direction key.
	ErrSequenceExhausted = errors.New("protocol: sequence exhausted")
	// ErrInvalidUserID is returned by Prepare for a non-positive user id.
	ErrInvalidUserID = errors.New("protocol: user id must be positive")
	// ErrSessionNotFound is returned when a session id is unknown or expired.
	ErrSessionNotFound = errors.New("protocol: session not found")
	// ErrSessionNotOwned is returned when Delete names another user's session.
	ErrSessionNotOwned = errors.New("protocol: session belongs to another user")
	// ErrNoKey is returned when an encrypted session lacks its direction key.
	ErrNoKey = errors.New("protocol: encrypted session has no key")
	// ErrNoPeer is returned by Send before the client's first validated UDP path.
	ErrNoPeer = errors.New("protocol: client address unknown")
	// ErrChannelNotRegistered is returned by Send for an unknown stream type.
	ErrChannelNotRegistered = errors.New("protocol: channel type is not registered")
	// ErrInvalidMediaHeader is returned by Send for unsupported codec/ptime/flags.
	ErrInvalidMediaHeader = errors.New("protocol: invalid media header")
	// ErrInvalidSpeakerID is returned by Send when speaker_id <= 0.
	ErrInvalidSpeakerID = errors.New("protocol: speaker_id must be positive")
	// ErrPayloadTooLarge is returned by Send when audio data exceeds the
	// negotiated per-packet maximum for the session's mode.
	ErrPayloadTooLarge = errors.New("protocol: payload exceeds maximum packet size")
	// ErrSessionPrecondition is returned when activation's expected old session
	// does not match the user's current session.
	ErrSessionPrecondition = errors.New("protocol: session activation precondition failed")
	// ErrSessionExpired is returned when the expected old session expires at the
	// activation boundary.
	ErrSessionExpired = errors.New("protocol: expected session expired during activation")
)

// Limits controls per-session transport budgets. SessionPacketsPerSec is the
// c2s token-bucket refill rate; SessionBurst is the initial bucket capacity.
type Limits struct {
	SessionPacketsPerSec int
	SessionBurst         int
}

// DefaultLimits returns the protocol default session budgets.
func DefaultLimits() Limits {
	return Limits{
		SessionPacketsPerSec: SessionPacketsPerSec,
		SessionBurst:         SessionBurst,
	}
}

// RevocationReason is the unified Protocol v2 voice revocation/termination
// reason shared 1:1 between UDP 0x05 REVOCATION and WS voice.authority.updated.
type RevocationReason uint8

const (
	RevocationReplaced       RevocationReason = 1
	RevocationLeft           RevocationReason = 2
	RevocationChannelDeleted RevocationReason = 3
	RevocationAccessLost     RevocationReason = 4
	RevocationKicked         RevocationReason = 5
	RevocationBanned         RevocationReason = 6
	RevocationAuthRevoked    RevocationReason = 7
	RevocationExpired        RevocationReason = 8
	RevocationServerShutdown RevocationReason = 9
)

// String returns the canonical Protocol v2 string name for r.
func (r RevocationReason) String() string {
	switch r {
	case RevocationReplaced:
		return "replaced"
	case RevocationLeft:
		return "left"
	case RevocationChannelDeleted:
		return "channel_deleted"
	case RevocationAccessLost:
		return "access_lost"
	case RevocationKicked:
		return "kicked"
	case RevocationBanned:
		return "banned"
	case RevocationAuthRevoked:
		return "auth_revoked"
	case RevocationExpired:
		return "expired"
	case RevocationServerShutdown:
		return "server_shutdown"
	default:
		return "auth_revoked"
	}
}

// normalizeRevocationReason maps zero or unknown enum values to
// RevocationAuthRevoked so invalid zero bytes are never emitted on the wire.
func normalizeRevocationReason(r RevocationReason) RevocationReason {
	if r < RevocationReplaced || r > RevocationServerShutdown {
		return RevocationAuthRevoked
	}
	return r
}

// RevokedSessionSnapshot is the only state handed to RevocationHandler.
type RevokedSessionSnapshot struct {
	ID        [16]byte
	UserID    int64
	Encrypted bool
	S2CAEAD   cipher.AEAD  // immutable AEAD instance shared with the deleted session
	Remote    *net.UDPAddr // deep copy of the learned client address
	SendSeq   uint64       // reserved inside Session.mu before deletion; 0 = exhausted
}

// RevocationHandler receives snapshots for preempted and revoked sessions.
// The callback runs outside Manager and Session locks.
type RevocationHandler func(reason RevocationReason, snap RevokedSessionSnapshot)

// RevocationCleanup is the best-effort work that runs after a session has been
// removed from Manager indexes and caller locks have been released.
type RevocationCleanup func()

// SessionSendDrain waits until all Send operations that claimed a session
// before its removal have completed.
type SessionSendDrain func()

// ExpiryHandler receives sessions that expired naturally.
type ExpiryHandler func(userID int64, sessionID [16]byte)

// ExpiryBarrierHandler receives a natural-expiry or voluntary-BYE teardown
// callback together with the removed session's send barrier.
type ExpiryBarrierHandler func(userID int64, sessionID [16]byte, drain SessionSendDrain)

// SessionInfo is the result of a successful ActivatePrepared call.
type SessionInfo struct {
	ID               [16]byte
	UserID           int64
	Encrypted        bool
	MasterKey        []byte // nil in plaintext mode
	ExpiresAt        int64  // Unix milliseconds at creation time; slides with traffic
	ReplacedPrevious bool   // whether activation preempted an active session
}

// SessionSnapshot is immutable diagnostic state for one session.
type SessionSnapshot struct {
	ID            [16]byte
	UserID        int64
	DeviceID      string
	CreatedAt     int64
	ExpiresAt     int64
	Encrypted     bool
	RemotePresent bool
}

// PreparedSession owns a fully allocated but unpublished session for one Manager.
type PreparedSession struct {
	mu      sync.Mutex
	owner   *Manager
	session *Session
	info    SessionInfo
	used    bool
}

// Info returns the unpublished session negotiation result with a copied key.
func (p *PreparedSession) Info() SessionInfo {
	if p == nil {
		return SessionInfo{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	info := p.info
	info.MasterKey = append([]byte(nil), p.info.MasterKey...)
	return info
}

// Session is one user's active voice session. Mutable state is guarded by mu;
// path validation (pending*) and periodic RTT probing (rttProbe*) maintain
// strictly separate slots so periodic RTT probes never clobber NAT migration
// or emit spurious PATH_CONFIRMED frames.
type Session struct {
	ID               [16]byte
	UserID           int64
	DeviceID         string
	CreatedAt        int64 // Unix milliseconds
	ExpiresAt        int64 // sliding SessionTTL deadline (90s)
	livenessDeadline int64 // sliding LivenessTimeout deadline (20s) once UDP traffic starts; 0 before first packet
	encrypted        bool
	c2sAEAD          cipher.AEAD
	s2cAEAD          cipher.AEAD
	rxBudget         *TokenBucket
	remote           *net.UDPAddr

	// Path validation / NAT migration slot (purpose = PathPurposeValidate).
	pendingRemote      *net.UDPAddr
	pendingToken       [PathTokenSize]byte
	pendingHasToken    bool
	pendingSentAt      time.Time
	pendingLastProbeAt time.Time
	pendingRxBytes     int64
	pendingTxBytes     int64

	// Independent periodic RTT probe slot (purpose = PathPurposeRTTProbe).
	rttProbeToken    [PathTokenSize]byte
	rttProbeHasToken bool
	rttProbeSentAt   time.Time
	lastRTTProbeAt   time.Time

	rxReplay *ReplayWindow
	sendSeq  uint64
	active   bool
	mu       sync.Mutex
	sendMu   sync.Mutex
}

// expiryBarrier retains the send ordering barrier after natural expiry or BYE
// removes a session from Manager indexes.
type expiryBarrier struct {
	manager *Manager
	id      [16]byte
	session *Session
	once    sync.Once
}

// drain releases the removed session's in-flight sends once and clears the
// retained barrier entry from Manager.
func (b *expiryBarrier) drain() {
	if b == nil {
		return
	}
	b.once.Do(func() {
		drainSessionSends(b.session)
		b.manager.clearExpiryBarrier(b.id, b)
	})
}

// Manager is the in-memory session registry. Lock order is always
// Manager.mu -> Session.mu.
type Manager struct {
	mu              sync.Mutex
	sessions        map[[16]byte]*Session
	byUser          map[int64][16]byte
	now             func() time.Time
	limits          Limits
	onRevoke        RevocationHandler
	onExpire        ExpiryHandler
	onExpireBarrier ExpiryBarrierHandler
	onByeBarrier    ExpiryBarrierHandler
	expiryBarriers  map[[16]byte]*expiryBarrier
}

// NewManager returns an empty Manager with default limits.
func NewManager(now func() time.Time) *Manager {
	m, _ := NewManagerWithLimits(now, DefaultLimits())
	return m
}

// NewManagerWithLimits returns an empty Manager with explicit transport budgets.
func NewManagerWithLimits(now func() time.Time, limits Limits) (*Manager, error) {
	if now == nil {
		now = time.Now
	}
	if limits.SessionPacketsPerSec <= 0 || limits.SessionBurst <= 0 {
		return nil, errors.New("protocol: session limits must be positive")
	}
	return &Manager{
		sessions:       make(map[[16]byte]*Session),
		byUser:         make(map[int64][16]byte),
		now:            now,
		limits:         limits,
		expiryBarriers: make(map[[16]byte]*expiryBarrier),
	}, nil
}

// SetRevocationHandler installs the handler that receives best-effort UDP
// revocation notifications.
func (m *Manager) SetRevocationHandler(handler RevocationHandler) {
	m.mu.Lock()
	m.onRevoke = handler
	m.mu.Unlock()
}

// SetExpiryHandler installs the callback for naturally expired sessions.
func (m *Manager) SetExpiryHandler(handler ExpiryHandler) {
	m.mu.Lock()
	m.onExpire = handler
	m.onExpireBarrier = nil
	m.mu.Unlock()
}

// SetExpiryBarrierHandler installs the natural-expiry callback that carries a
// send barrier for exact control-plane teardown.
func (m *Manager) SetExpiryBarrierHandler(handler ExpiryBarrierHandler) {
	m.mu.Lock()
	m.onExpireBarrier = handler
	m.onExpire = nil
	m.mu.Unlock()
}

// SetByeBarrierHandler installs the non-blocking callback invoked when a client
// sends a valid UDP 0x06 BYE frame so the control plane clears the voice
// session immediately with reason "left".
func (m *Manager) SetByeBarrierHandler(handler ExpiryBarrierHandler) {
	m.mu.Lock()
	m.onByeBarrier = handler
	m.mu.Unlock()
}

// nowMillis samples the manager clock as a Unix millisecond timestamp.
func (m *Manager) nowMillis() int64 {
	return m.now().UnixMilli()
}

// Prepare performs every fallible session allocation without publishing it to
// the Manager.
func (m *Manager) Prepare(userID int64, deviceID string, encrypted bool) (*PreparedSession, error) {
	if userID <= 0 {
		return nil, ErrInvalidUserID
	}

	id, err := randomSessionID()
	if err != nil {
		return nil, err
	}

	var masterKey, c2s, s2c []byte
	var c2sAEAD, s2cAEAD cipher.AEAD
	if encrypted {
		masterKey, err = GenerateMasterKey()
		if err != nil {
			return nil, err
		}
		c2s, s2c, err = DeriveDirectionKeys(id, masterKey)
		if err != nil {
			return nil, err
		}
		if c2sAEAD, err = newGCM(c2s); err != nil {
			return nil, err
		}
		if s2cAEAD, err = newGCM(s2c); err != nil {
			return nil, err
		}
	}

	nowMS := m.nowMillis()
	sess := newSession(id, userID, deviceID, encrypted, nowMS, c2sAEAD, s2cAEAD, m.limits, m.now)
	sess.mu.Lock()
	expiresAt := sess.ExpiresAt
	sess.mu.Unlock()

	return &PreparedSession{
		owner:   m,
		session: sess,
		info: SessionInfo{
			ID:        id,
			UserID:    userID,
			Encrypted: encrypted,
			MasterKey: masterKey,
			ExpiresAt: expiresAt,
		},
	}, nil
}

// ActivationCleanup performs the old-session best-effort UDP notification after
// the old session's send barrier has been drained.
type ActivationCleanup func()

// ActivatePreparedStaged publishes prepared when the user's current session
// matches expectedOldID.
func (m *Manager) ActivatePreparedStaged(prepared *PreparedSession, expectedOldID *[16]byte) (SessionInfo, SessionSendDrain, ActivationCleanup, error) {
	return m.activatePreparedStaged(prepared, expectedOldID, false)
}

// ActivatePreparedStagedAfterNaturalExpiry publishes prepared when the
// expected session was already removed by natural expiry.
func (m *Manager) ActivatePreparedStagedAfterNaturalExpiry(prepared *PreparedSession, expectedOldID *[16]byte) (SessionInfo, SessionSendDrain, ActivationCleanup, error) {
	return m.activatePreparedStaged(prepared, expectedOldID, true)
}

// activatePreparedStaged performs the staged activation under one Manager
// critical section.
func (m *Manager) activatePreparedStaged(prepared *PreparedSession, expectedOldID *[16]byte, allowMissingExpected bool) (SessionInfo, SessionSendDrain, ActivationCleanup, error) {
	if prepared == nil || prepared.session == nil || prepared.owner != m {
		return SessionInfo{}, nil, nil, ErrSessionPrecondition
	}
	prepared.mu.Lock()
	if prepared.used {
		prepared.mu.Unlock()
		return SessionInfo{}, nil, nil, ErrSessionPrecondition
	}
	userID := prepared.session.UserID
	m.mu.Lock()
	nowMS := m.nowMillis()
	currentID, exists := m.byUser[userID]
	if expectedOldID != nil && (!exists || currentID != *expectedOldID) && !(allowMissingExpected && !exists) {
		m.mu.Unlock()
		prepared.mu.Unlock()
		return SessionInfo{}, nil, nil, ErrSessionPrecondition
	}
	if expectedOldID != nil && exists {
		old, ok := m.sessions[currentID]
		if !ok {
			m.mu.Unlock()
			prepared.mu.Unlock()
			return SessionInfo{}, nil, nil, ErrSessionPrecondition
		}
		old.mu.Lock()
		if old.expiredLocked(nowMS) {
			old.deactivateLocked()
			delete(m.sessions, currentID)
			delete(m.byUser, userID)
			barrierHandler := m.onExpireBarrier
			expiryHandler := m.onExpire
			drain := m.newExpiryDrainLocked(currentID, old)
			old.mu.Unlock()
			m.mu.Unlock()
			prepared.mu.Unlock()
			if barrierHandler != nil {
				barrierHandler(userID, currentID, drain)
			} else if expiryHandler != nil {
				expiryHandler(userID, currentID)
			}
			return SessionInfo{}, nil, nil, ErrSessionExpired
		}
		old.mu.Unlock()
	}
	var missingExpectedDrain SessionSendDrain
	if allowMissingExpected && expectedOldID != nil && !exists {
		missingExpectedDrain = m.pendingExpiryDrainLocked(*expectedOldID)
	}
	prepared.session.mu.Lock()
	preparedExpired := prepared.session.expiredLocked(nowMS)
	prepared.session.mu.Unlock()
	if preparedExpired {
		m.mu.Unlock()
		prepared.mu.Unlock()
		return SessionInfo{}, nil, nil, ErrSessionExpired
	}
	prepared.used = true
	replaced := false
	var removedSession *Session
	var revokeHandler RevocationHandler
	if oldID, exists := m.byUser[userID]; exists {
		if old, ok := m.sessions[oldID]; ok {
			old.mu.Lock()
			if !old.expiredLocked(nowMS) {
				replaced = true
			}
			old.deactivateLocked()
			old.mu.Unlock()
			delete(m.sessions, oldID)
			removedSession = old
		}
		delete(m.byUser, userID)
	}
	m.sessions[prepared.session.ID] = prepared.session
	m.byUser[userID] = prepared.session.ID
	revokeHandler = m.onRevoke
	m.mu.Unlock()
	prepared.mu.Unlock()

	info := prepared.info
	info.ReplacedPrevious = replaced
	info.MasterKey = append([]byte(nil), info.MasterKey...)
	drain := missingExpectedDrain
	if removedSession != nil {
		drain = SessionSendDrain(func() {
			drainSessionSends(removedSession)
		})
	}
	cleanup := ActivationCleanup(func() {
		runRevocation(revocationWork{session: removedSession, reason: RevocationReplaced, handler: revokeHandler, notify: replaced})
	})
	return info, drain, cleanup, nil
}

// ActivatePrepared publishes prepared and immediately performs its old-session
// cleanup.
func (m *Manager) ActivatePrepared(prepared *PreparedSession, expectedOldID *[16]byte) (SessionInfo, error) {
	info, drain, cleanup, err := m.ActivatePreparedStaged(prepared, expectedOldID)
	if err != nil {
		return SessionInfo{}, err
	}
	if drain != nil {
		drain()
	}
	if cleanup != nil {
		cleanup()
	}
	return info, nil
}

// newSession initializes a session with a fresh replay window and rate budget.
func newSession(id [16]byte, userID int64, deviceID string, encrypted bool, nowMS int64, c2sAEAD, s2cAEAD cipher.AEAD, limits Limits, now func() time.Time) *Session {
	return &Session{
		ID:        id,
		UserID:    userID,
		DeviceID:  deviceID,
		CreatedAt: nowMS,
		ExpiresAt: nowMS + SessionTTL.Milliseconds(),
		encrypted: encrypted,
		c2sAEAD:   c2sAEAD,
		s2cAEAD:   s2cAEAD,
		rxBudget:  NewTokenBucket(float64(limits.SessionPacketsPerSec), limits.SessionBurst, now),
		rxReplay:  &ReplayWindow{},
		active:    true,
	}
}

// Get returns an immutable snapshot for id, or false if unknown or expired.
func (m *Manager) Get(id [16]byte) (SessionSnapshot, bool) {
	sess, _, ok := m.getSessionStaged(id)
	if !ok {
		return SessionSnapshot{}, false
	}
	sess.mu.Lock()
	if !sess.active {
		sess.mu.Unlock()
		return SessionSnapshot{}, false
	}
	snap := SessionSnapshot{ID: sess.ID, UserID: sess.UserID, DeviceID: sess.DeviceID, CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt, Encrypted: sess.encrypted, RemotePresent: sess.remote != nil}
	sess.mu.Unlock()
	return snap, true
}

// GetStaged returns an immutable snapshot and any retained natural-expiry send
// barrier when id has already expired.
func (m *Manager) GetStaged(id [16]byte) (SessionSnapshot, SessionSendDrain, bool) {
	sess, drain, ok := m.getSessionStaged(id)
	if !ok {
		return SessionSnapshot{}, drain, false
	}
	sess.mu.Lock()
	if !sess.active {
		sess.mu.Unlock()
		return SessionSnapshot{}, m.pendingExpiryDrain(id), false
	}
	snap := SessionSnapshot{ID: sess.ID, UserID: sess.UserID, DeviceID: sess.DeviceID, CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt, Encrypted: sess.encrypted, RemotePresent: sess.remote != nil}
	sess.mu.Unlock()
	return snap, nil, true
}

// getSession returns the live internal session for UDP operations.
func (m *Manager) getSession(id [16]byte) (*Session, bool) {
	sess, _, ok := m.getSessionStaged(id)
	return sess, ok
}

// getSessionStaged is the common lookup path for UDP operations and staged
// application lookups.
func (m *Manager) getSessionStaged(id [16]byte) (*Session, SessionSendDrain, bool) {
	m.mu.Lock()

	sess, ok := m.sessions[id]
	if !ok {
		drain := m.pendingExpiryDrainLocked(id)
		m.mu.Unlock()
		return nil, drain, false
	}
	nowMS := m.nowMillis()
	sess.mu.Lock()
	expired := sess.expiredLocked(nowMS)
	if expired {
		sess.deactivateLocked()
	}
	sess.mu.Unlock()
	if !expired {
		m.mu.Unlock()
		return sess, nil, true
	}

	m.deleteLocked(id, sess.UserID)
	handler := m.onExpire
	barrierHandler := m.onExpireBarrier
	drain := m.newExpiryDrainLocked(id, sess)
	m.mu.Unlock()
	if barrierHandler != nil {
		barrierHandler(sess.UserID, id, drain)
	} else if handler != nil {
		handler(sess.UserID, id)
	}
	return nil, drain, false
}

// HandleBye immediately deactivates and removes a session that transmitted a
// valid UDP 0x06 BYE datagram and notifies the control-plane BYE callback
// without blocking the UDP ingress loop.
func (m *Manager) HandleBye(id [16]byte, userID int64) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok || sess.UserID != userID {
		m.mu.Unlock()
		return
	}
	sess.mu.Lock()
	sess.deactivateLocked()
	sess.mu.Unlock()
	m.deleteLocked(id, userID)
	byeHandler := m.onByeBarrier
	drain := m.newByeDrainLocked(id, sess)
	m.mu.Unlock()

	if byeHandler != nil {
		byeHandler(userID, id, drain)
	}
}

// SessionIDByUser returns the active session id for userID.
func (m *Manager) SessionIDByUser(userID int64) ([16]byte, bool) {
	m.mu.Lock()

	id, ok := m.byUser[userID]
	if !ok {
		m.mu.Unlock()
		return [16]byte{}, false
	}
	sess, ok := m.sessions[id]
	if !ok {
		delete(m.byUser, userID)
		m.mu.Unlock()
		return [16]byte{}, false
	}

	nowMS := m.nowMillis()
	sess.mu.Lock()
	expired := sess.expiredLocked(nowMS)
	if expired {
		sess.deactivateLocked()
	}
	sess.mu.Unlock()
	if !expired {
		m.mu.Unlock()
		return id, true
	}

	m.deleteLocked(id, sess.UserID)
	handler := m.onExpire
	barrierHandler := m.onExpireBarrier
	drain := m.newExpiryDrainLocked(id, sess)
	m.mu.Unlock()
	if barrierHandler != nil {
		barrierHandler(sess.UserID, id, drain)
	} else if handler != nil {
		handler(sess.UserID, id)
	}
	return [16]byte{}, false
}

// InvalidateUser deletes the active session registered to userID and emits a
// best-effort UDP revocation notification carrying reason.
func (m *Manager) InvalidateUser(userID int64, reason RevocationReason) int {
	reason = normalizeRevocationReason(reason)
	m.mu.Lock()

	id, exists := m.byUser[userID]
	if !exists {
		m.mu.Unlock()
		return 0
	}
	sess, ok := m.sessions[id]
	if !ok {
		delete(m.byUser, userID)
		m.mu.Unlock()
		return 0
	}

	nowMS := m.nowMillis()
	sess.mu.Lock()
	active := !sess.expiredLocked(nowMS)
	sess.deactivateLocked()
	sess.mu.Unlock()

	delete(m.sessions, id)
	delete(m.byUser, userID)
	handler := m.onRevoke
	m.mu.Unlock()

	runRevocation(revocationWork{session: sess, reason: reason, handler: handler, notify: active})
	return 1
}

// Delete removes the session named by id when it belongs to userID and waits
// for already-reserved sends before returning. Voluntary deletion emits no
// revocation notification.
func (m *Manager) Delete(id [16]byte, userID int64) error {
	drain, err := m.DeleteStaged(id, userID)
	if drain != nil {
		drain()
	}
	return err
}

// DeleteStaged removes the session named by id from Manager indexes and returns
// its send barrier without emitting a revocation notification.
func (m *Manager) DeleteStaged(id [16]byte, userID int64) (SessionSendDrain, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		drain := m.pendingExpiryDrainLocked(id)
		m.mu.Unlock()
		return drain, ErrSessionNotFound
	}
	if sess.UserID != userID {
		m.mu.Unlock()
		return nil, ErrSessionNotOwned
	}
	nowMS := m.nowMillis()
	sess.mu.Lock()
	expired := sess.expiredLocked(nowMS)
	sess.deactivateLocked()
	sess.mu.Unlock()
	m.deleteLocked(id, userID)
	m.mu.Unlock()
	drain := SessionSendDrain(func() {
		drainSessionSends(sess)
	})
	if expired {
		return drain, ErrSessionNotFound
	}
	return drain, nil
}

// Revoke removes exactly id when it belongs to userID and drains its send
// barrier before issuing the best-effort revocation notification with reason.
func (m *Manager) Revoke(id [16]byte, userID int64, reason RevocationReason) error {
	cleanup, err := m.RevokeStaged(id, userID, reason)
	if cleanup != nil {
		cleanup()
	}
	return err
}

// RevokeStaged makes id inactive synchronously and returns the post-unlock
// drain and revocation notification work carrying reason.
func (m *Manager) RevokeStaged(id [16]byte, userID int64, reason RevocationReason) (RevocationCleanup, error) {
	reason = normalizeRevocationReason(reason)
	sess, active, handler, err := m.revokeStaged(id, userID)
	if sess == nil {
		if errors.Is(err, ErrSessionNotFound) {
			if drain := m.pendingExpiryDrain(id); drain != nil {
				return RevocationCleanup(func() { drain() }), err
			}
		}
		return nil, err
	}
	cleanup := m.revocationCleanup(sess, active, reason, handler)
	if !active {
		return cleanup, ErrSessionNotFound
	}
	return cleanup, nil
}

// RevokeStagedForPublication removes one exact session and returns separate
// send-drain and revocation notification work carrying reason.
func (m *Manager) RevokeStagedForPublication(id [16]byte, userID int64, reason RevocationReason) (SessionSendDrain, RevocationCleanup, error) {
	reason = normalizeRevocationReason(reason)
	sess, active, handler, err := m.revokeStaged(id, userID)
	if sess == nil {
		if errors.Is(err, ErrSessionNotFound) {
			return m.pendingExpiryDrain(id), nil, err
		}
		return nil, nil, err
	}
	drain := SessionSendDrain(func() {
		drainSessionSends(sess)
	})
	cleanup := m.revocationCleanup(sess, active, reason, handler)
	if !active {
		return drain, cleanup, ErrSessionNotFound
	}
	return drain, cleanup, nil
}

// revokeStaged deactivates and removes one exact session without waiting for
// its send barrier.
func (m *Manager) revokeStaged(id [16]byte, userID int64) (*Session, bool, RevocationHandler, error) {
	m.mu.Lock()
	sess, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return nil, false, nil, ErrSessionNotFound
	}
	if sess.UserID != userID {
		m.mu.Unlock()
		return nil, false, nil, ErrSessionNotOwned
	}
	nowMS := m.nowMillis()
	sess.mu.Lock()
	active := !sess.expiredLocked(nowMS)
	sess.deactivateLocked()
	sess.mu.Unlock()
	m.deleteLocked(id, userID)
	handler := m.onRevoke
	m.mu.Unlock()
	return sess, active, handler, nil
}

// revocationCleanup builds the post-drain notification work shared by staged
// revocation entry points.
func (m *Manager) revocationCleanup(sess *Session, active bool, reason RevocationReason, handler RevocationHandler) RevocationCleanup {
	return RevocationCleanup(func() {
		runRevocation(revocationWork{session: sess, reason: reason, handler: handler, notify: active})
	})
}

// Purge deletes every expired session (enforcing both SessionTTL and
// LivenessTimeout) and emits expiry callbacks outside Manager locks.
func (m *Manager) Purge() int {
	type expiredSession struct {
		id     [16]byte
		userID int64
		drain  SessionSendDrain
	}

	m.mu.Lock()
	nowMS := m.nowMillis()
	var expired []expiredSession
	for id, sess := range m.sessions {
		sess.mu.Lock()
		isExpired := sess.expiredLocked(nowMS)
		if isExpired {
			sess.deactivateLocked()
		}
		sess.mu.Unlock()
		if isExpired {
			m.deleteLocked(id, sess.UserID)
			expired = append(expired, expiredSession{id: id, userID: sess.UserID, drain: m.newExpiryDrainLocked(id, sess)})
		}
	}
	handler := m.onExpire
	barrierHandler := m.onExpireBarrier
	m.mu.Unlock()

	if barrierHandler != nil {
		for _, sess := range expired {
			barrierHandler(sess.userID, sess.id, sess.drain)
		}
	} else if handler != nil {
		for _, sess := range expired {
			handler(sess.userID, sess.id)
		}
	}
	return len(expired)
}

// newExpiryDrainLocked creates the barrier for a naturally expired session.
func (m *Manager) newExpiryDrainLocked(id [16]byte, session *Session) SessionSendDrain {
	drain := SessionSendDrain(func() { drainSessionSends(session) })
	if m.onExpireBarrier == nil {
		return drain
	}
	barrier := &expiryBarrier{manager: m, id: id, session: session}
	m.expiryBarriers[id] = barrier
	return barrier.drain
}

// newByeDrainLocked creates the barrier for a session closed via UDP BYE.
func (m *Manager) newByeDrainLocked(id [16]byte, session *Session) SessionSendDrain {
	drain := SessionSendDrain(func() { drainSessionSends(session) })
	if m.onByeBarrier == nil {
		return drain
	}
	barrier := &expiryBarrier{manager: m, id: id, session: session}
	m.expiryBarriers[id] = barrier
	return barrier.drain
}

// pendingExpiryDrain returns a previously queued teardown barrier.
func (m *Manager) pendingExpiryDrain(id [16]byte) SessionSendDrain {
	m.mu.Lock()
	drain := m.pendingExpiryDrainLocked(id)
	m.mu.Unlock()
	return drain
}

// pendingExpiryDrainLocked returns a previously queued teardown barrier while
// Manager.mu is held.
func (m *Manager) pendingExpiryDrainLocked(id [16]byte) SessionSendDrain {
	if barrier := m.expiryBarriers[id]; barrier != nil {
		return barrier.drain
	}
	return nil
}

// clearExpiryBarrier drops a completed teardown barrier if it is still current.
func (m *Manager) clearExpiryBarrier(id [16]byte, barrier *expiryBarrier) {
	m.mu.Lock()
	if current := m.expiryBarriers[id]; current == barrier {
		delete(m.expiryBarriers, id)
	}
	m.mu.Unlock()
}

// Len returns the current number of table entries.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// deleteLocked removes id from the table and user index while Manager.mu is held.
func (m *Manager) deleteLocked(id [16]byte, userID int64) {
	delete(m.sessions, id)
	if current, ok := m.byUser[userID]; ok && current == id {
		delete(m.byUser, userID)
	}
}

// expiredLocked reports whether either SessionTTL (90s) or active UDP
// LivenessTimeout (20s once traffic has started) has elapsed.
func (s *Session) expiredLocked(nowMS int64) bool {
	if nowMS >= s.ExpiresAt {
		return true
	}
	if s.livenessDeadline > 0 && nowMS >= s.livenessDeadline {
		return true
	}
	return false
}

// touchLocked slides both SessionTTL and active LivenessTimeout forward.
// Never call this for ControlOpBye.
func (s *Session) touchLocked(nowMS int64) {
	s.ExpiresAt = nowMS + SessionTTL.Milliseconds()
	s.livenessDeadline = nowMS + LivenessTimeout.Milliseconds()
}

// deactivateLocked makes a removed session reject every future receive and
// send reservation.
func (s *Session) deactivateLocked() {
	s.active = false
}

// cryptoSnapshot copies the c2s AEAD handle and mode out of the session.
func (s *Session) cryptoSnapshot() (encrypted bool, c2sAEAD cipher.AEAD) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.encrypted, s.c2sAEAD
}

type receiveDecision uint8

const (
	receiveAccepted receiveDecision = iota
	receiveDroppedReplay
	receiveDroppedRateLimit
	receiveDroppedInactive
)

// pathChallengePlan describes one s2c 0x03 PATH_CHALLENGE datagram (16B token
// + 1B purpose) to enqueue outside Session.mu.
type pathChallengePlan struct {
	remote  *net.UDPAddr
	token   [PathTokenSize]byte
	purpose PathChallengePurpose
}

// acceptOutcome summarizes all side effects to enqueue outside Session.mu
// after acceptPacket finishes its short critical section.
type acceptOutcome struct {
	decision        receiveDecision
	challenge       *pathChallengePlan
	pongRemote      *net.UDPAddr
	confirmedRemote *net.UDPAddr
	rtt             time.Duration
	pathValidated   bool
	rttMeasured     bool
	byeReceived     bool
}

// acceptPacket atomically validates liveness, replay, and authenticated rate
// budget before advancing the replay window and updating path/RTT state.
//
// Process invariants:
//   - ControlOpBye NEVER slides TTL/liveness; it immediately clears peer state
//     and marks byeReceived=true so the caller removes the session from Manager
//     and notifies the control plane outside Session.mu.
//   - Path validation (purpose=0) and periodic RTT probes (purpose=1) use
//     independent token slots so RTT probing never clobbers an in-flight NAT
//     migration and only purpose=0 emits PATH_CONFIRMED.
func (s *Session) acceptPacket(seq uint64, now time.Time, remote *net.UDPAddr, datagramBytes int, controlOp ControlOp, controlPayload []byte) acceptOutcome {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return acceptOutcome{decision: receiveDroppedInactive}
	}
	if !s.rxReplay.WouldAccept(seq) {
		return acceptOutcome{decision: receiveDroppedReplay}
	}
	if !s.rxBudget.TakeAt(now) {
		return acceptOutcome{decision: receiveDroppedRateLimit}
	}
	accepted, advanced := s.rxReplay.Accept(seq)
	if !accepted {
		panic("protocol: replay window changed while session lock held")
	}

	if controlOp == ControlOpBye {
		// Never call touchLocked on BYE: clear peer addresses and signal the
		// caller to deactivate and tear down the session immediately.
		s.remote = nil
		s.pendingRemote = nil
		s.pendingHasToken = false
		s.pendingRxBytes = 0
		s.pendingTxBytes = 0
		s.pendingLastProbeAt = time.Time{}
		s.rttProbeHasToken = false
		return acceptOutcome{decision: receiveAccepted, byeReceived: true}
	}

	s.touchLocked(now.UnixMilli())

	if remote == nil {
		return acceptOutcome{decision: receiveAccepted}
	}

	if controlOp == ControlOpPathResponse {
		// 1. Check pending path validation / NAT migration slot (purpose=0).
		if s.pendingHasToken && s.pendingRemote != nil && sameUDPAddr(s.pendingRemote, remote) && len(controlPayload) == PathTokenSize && subtle.ConstantTimeCompare(controlPayload, s.pendingToken[:]) == 1 {
			measured := now.Sub(s.pendingSentAt)
			if measured < 0 {
				measured = 0
			}
			confirmed := cloneUDPAddr(remote)
			s.remote = confirmed
			s.pendingRemote = nil
			s.pendingHasToken = false
			s.pendingRxBytes = 0
			s.pendingTxBytes = 0
			s.pendingLastProbeAt = time.Time{}
			// Path changed/initialized: reset periodic RTT probe schedule.
			s.rttProbeHasToken = false
			s.lastRTTProbeAt = now
			return acceptOutcome{
				decision:        receiveAccepted,
				confirmedRemote: cloneUDPAddr(confirmed),
				rtt:             measured,
				pathValidated:   true,
				rttMeasured:     true,
			}
		}
		// 2. Check periodic RTT probe slot on the already validated path (purpose=1).
		// Does NOT emit PATH_CONFIRMED and does NOT disturb pendingRemote.
		if s.rttProbeHasToken && s.remote != nil && sameUDPAddr(s.remote, remote) && len(controlPayload) == PathTokenSize && subtle.ConstantTimeCompare(controlPayload, s.rttProbeToken[:]) == 1 {
			measured := now.Sub(s.rttProbeSentAt)
			if measured < 0 {
				measured = 0
			}
			s.rttProbeHasToken = false
			return acceptOutcome{
				decision:    receiveAccepted,
				rtt:         measured,
				rttMeasured: true,
			}
		}
		return acceptOutcome{decision: receiveAccepted}
	}

	// Already validated path: reply PONG immediately to PING, expire any stuck
	// RTT probe after pathPendingTimeout, and trigger periodic purpose=1 RTT
	// probes without touching any concurrent pendingRemote migration slot.
	if s.remote != nil && sameUDPAddr(s.remote, remote) {
		if s.rttProbeHasToken && now.Sub(s.rttProbeSentAt) >= pathPendingTimeout {
			s.rttProbeHasToken = false
		}
		var pong *net.UDPAddr
		if controlOp == ControlOpPing {
			pong = cloneUDPAddr(s.remote)
		}
		if !s.rttProbeHasToken && (s.lastRTTProbeAt.IsZero() || now.Sub(s.lastRTTProbeAt) >= pathRTTProbeInterval) {
			var token [PathTokenSize]byte
			if _, err := rand.Read(token[:]); err == nil {
				s.rttProbeToken = token
				s.rttProbeHasToken = true
				s.rttProbeSentAt = now
				s.lastRTTProbeAt = now
				return acceptOutcome{
					decision:   receiveAccepted,
					pongRemote: pong,
					challenge: &pathChallengePlan{
						remote:  cloneUDPAddr(s.remote),
						token:   token,
						purpose: PathPurposeRTTProbe,
					},
				}
			}
		}
		return acceptOutcome{decision: receiveAccepted, pongRemote: pong}
	}

	// Migration only follows high-water advancement once a path is validated so
	// late in-window packets from an old NAT mapping never trigger rollback.
	if s.remote != nil && !advanced {
		return acceptOutcome{decision: receiveAccepted}
	}

	if s.pendingRemote == nil || !sameUDPAddr(s.pendingRemote, remote) {
		var token [PathTokenSize]byte
		if _, err := rand.Read(token[:]); err != nil {
			return acceptOutcome{decision: receiveAccepted}
		}
		s.pendingRemote = cloneUDPAddr(remote)
		s.pendingToken = token
		s.pendingHasToken = true
		s.pendingRxBytes = int64(datagramBytes)
		s.pendingTxBytes = 0
		s.pendingSentAt = now
		s.pendingLastProbeAt = time.Time{}
	} else {
		s.pendingRxBytes += int64(datagramBytes)
	}

	challengeSize := int64(MinControlPacketSize(s.encrypted) + PathChallengePayloadSize)
	if (s.pendingLastProbeAt.IsZero() || now.Sub(s.pendingLastProbeAt) >= pathChallengeCooldown) && s.pendingTxBytes+challengeSize <= s.pendingRxBytes*pathAmplificationFactor {
		s.pendingTxBytes += challengeSize
		s.pendingLastProbeAt = now
		s.pendingSentAt = now
		return acceptOutcome{
			decision: receiveAccepted,
			challenge: &pathChallengePlan{
				remote:  cloneUDPAddr(s.pendingRemote),
				token:   s.pendingToken,
				purpose: PathPurposeValidate,
			},
		}
	}
	return acceptOutcome{decision: receiveAccepted}
}

// reserveControlSendSeq allocates the next s2c sequence for a control frame
// directed to an explicit address without requiring s.remote to be validated.
func (s *Session) reserveControlSendSeq() (seq uint64, encrypted bool, s2cAEAD cipher.AEAD, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return 0, false, nil, ErrSessionNotFound
	}
	if s.sendSeq == math.MaxUint64 {
		return 0, false, nil, ErrSequenceExhausted
	}
	if s.encrypted && s.s2cAEAD == nil {
		return 0, false, nil, ErrNoKey
	}
	s.sendSeq++
	return s.sendSeq, s.encrypted, s.s2cAEAD, nil
}

// sameUDPAddr compares two UDP addresses after unmapping IPv4-mapped IPv6
// addresses so loopback/dual-stack representations match consistently.
func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Port != b.Port || a.Zone != b.Zone {
		return false
	}
	addrA, okA := netip.AddrFromSlice(a.IP)
	addrB, okB := netip.AddrFromSlice(b.IP)
	if !okA || !okB {
		return false
	}
	return addrA.Unmap() == addrB.Unmap()
}

// reserveSendSeq allocates the next s2c sequence inside Session.mu, then
// snapshots the s2c AEAD handle and remote for use outside the lock.
func (s *Session) reserveSendSeq() (seq uint64, encrypted bool, s2cAEAD cipher.AEAD, remote *net.UDPAddr, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return 0, false, nil, nil, ErrSessionNotFound
	}
	if s.remote == nil {
		return 0, false, nil, nil, ErrNoPeer
	}
	if s.sendSeq == math.MaxUint64 {
		return 0, false, nil, nil, ErrSequenceExhausted
	}
	if s.encrypted && s.s2cAEAD == nil {
		return 0, false, nil, nil, ErrNoKey
	}
	s.sendSeq++
	return s.sendSeq, s.encrypted, s.s2cAEAD, cloneUDPAddr(s.remote), nil
}

// revocationWork retains a removed session until its in-flight Send operation
// has drained and any eligible UDP notification has been reserved.
type revocationWork struct {
	session *Session
	reason  RevocationReason
	handler RevocationHandler
	notify  bool
}

// runRevocation serializes explicit revocation behind old audio writes without
// holding Manager.mu.
func runRevocation(work revocationWork) {
	if work.session == nil {
		return
	}

	drainSessionSends(work.session)
	work.session.sendMu.Lock()
	var snapshot *RevokedSessionSnapshot
	if work.notify && work.handler != nil {
		work.session.mu.Lock()
		if work.session.remote != nil && work.session.sendSeq < math.MaxUint64 {
			snap := newRevokedSnapshotLocked(work.session)
			snapshot = &snap
		}
		work.session.mu.Unlock()
	}
	work.session.sendMu.Unlock()

	if snapshot != nil {
		work.handler(work.reason, *snapshot)
	}
}

// drainSessionSends waits for the session's in-flight packet writes without
// holding Manager.mu or Session.mu.
func drainSessionSends(session *Session) {
	if session == nil {
		return
	}
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
}

// newRevokedSnapshotLocked captures everything needed for a best-effort
// revocation notification while Session.mu is held after sendMu has drained.
func newRevokedSnapshotLocked(s *Session) RevokedSessionSnapshot {
	snap := RevokedSessionSnapshot{
		ID:        s.ID,
		UserID:    s.UserID,
		Encrypted: s.encrypted,
		S2CAEAD:   s.s2cAEAD,
		Remote:    cloneUDPAddr(s.remote),
	}
	if s.sendSeq < math.MaxUint64 {
		s.sendSeq++
		snap.SendSeq = s.sendSeq
	}
	return snap
}

// randomSessionID returns a cryptographically random protocol session ID.
func randomSessionID() ([16]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, err
	}
	return id, nil
}

// cloneUDPAddr deep-copies a UDP address so snapshots outlive read buffers.
func cloneUDPAddr(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{
		IP:   append(net.IP(nil), addr.IP...),
		Port: addr.Port,
		Zone: addr.Zone,
	}
}
