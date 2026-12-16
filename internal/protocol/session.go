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
	// SessionTTL is the heartbeat timeout. Clients send a type 0 heartbeat
	// every 15s when silent (six intervals inside this window, so five
	// consecutive lost heartbeats are tolerated); any authenticated packet,
	// audio or heartbeat, slides the deadline forward. The constants are
	// intentionally not configurable: they are protocol-level timing, not
	// deployment tuning.
	SessionTTL = 90 * time.Second

	// PurgeInterval is the background sweep period. Purge is the only full
	// table scan; the UDP hot path uses Get for a single session id. Worst
	// case a dead session is reclaimed after SessionTTL + PurgeInterval
	// (120s with these values).
	PurgeInterval = 30 * time.Second

	// pathAmplificationFactor bounds bytes transmitted to an unvalidated UDP
	// candidate address to 3x the bytes received from that address, preventing
	// UDP reflection amplification (RFC 9000 §8.1).
	pathAmplificationFactor = 3
	// pathChallengeCooldown bounds re-transmission of PATH_CHALLENGE to the
	// same unvalidated candidate address while waiting for PATH_RESPONSE.
	pathChallengeCooldown = 200 * time.Millisecond
	// pathRTTProbeInterval bounds how often a validated session emits a
	// periodic PATH_CHALLENGE to refresh voice.stats RTT telemetry.
	pathRTTProbeInterval = 10 * time.Second
	// pathPendingTimeout clears an unanswered PATH_CHALLENGE so a single lost
	// probe cannot freeze periodic RTT measurement permanently.
	pathPendingTimeout = 10 * time.Second
)

var (
	// ErrSequenceExhausted is returned when a session's s2c send sequence
	// reached math.MaxUint64. The sequence must never wrap: a reused seq
	// would reuse a GCM nonce under the same direction key. Reading keeps
	// working; only sending is disabled until the session expires.
	ErrSequenceExhausted = errors.New("protocol: sequence exhausted")
	// ErrInvalidUserID is returned by Prepare for a non-positive user id.
	ErrInvalidUserID = errors.New("protocol: user id must be positive")
	// ErrSessionNotFound is returned when a session id is unknown or expired.
	ErrSessionNotFound = errors.New("protocol: session not found")
	// ErrSessionNotOwned is returned when Delete names another user's session.
	ErrSessionNotOwned = errors.New("protocol: session belongs to another user")
	// ErrNoKey is returned when an encrypted session lacks its direction key,
	// which indicates a programming or state-construction error.
	ErrNoKey = errors.New("protocol: encrypted session has no key")
	// ErrNoPeer is returned by Send before the client's first valid packet
	// has taught the server its UDP address.
	ErrNoPeer = errors.New("protocol: client address unknown")
	// ErrChannelNotRegistered is returned by Send for an unknown stream type.
	ErrChannelNotRegistered = errors.New("protocol: channel type is not registered")
	// ErrInvalidSpeakerID is returned by Send when speaker_id <= 0. The s2c
	// channel subheader must carry the speaker's positive snowflake user id;
	// c2s traffic is always speaker_id 0.
	ErrInvalidSpeakerID = errors.New("protocol: speaker_id must be positive")
	// ErrPayloadTooLarge is returned by Send when audio data exceeds the
	// negotiated per-packet maximum for the session's mode.
	ErrPayloadTooLarge = errors.New("protocol: payload exceeds maximum packet size")
	// ErrSessionPrecondition is returned when activation's expected old session
	// does not match the user's current session.
	ErrSessionPrecondition = errors.New("protocol: session activation precondition failed")
	// ErrSessionExpired is returned when the expected old session expires at the
	// activation boundary. The caller must let natural-expiry teardown win
	// instead of publishing an explicit replacement transition.
	ErrSessionExpired = errors.New("protocol: expected session expired during activation")
)

// Limits controls per-session transport budgets. SessionPacketsPerSec is the
// c2s token-bucket refill rate; SessionBurst is the initial bucket capacity.
// Use DefaultLimits for protocol defaults; explicit limits must be positive.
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

// RevocationReason tells a best-effort UDP revocation notification why the
// old session died.
type RevocationReason uint8

const (
	// RevocationLeft means a voluntary leave or account session teardown ended
	// this voice session.
	RevocationLeft RevocationReason = 0x01
	// RevocationReplaced means a newer session for the same user preempted
	// this one (single-session-per-user semantics).
	RevocationReplaced RevocationReason = 0x02
	// RevocationKicked means a moderator kicked the user out of the voice
	// channel.
	RevocationKicked RevocationReason = 0x03
	// RevocationBanned means an administrator banned the user.
	RevocationBanned RevocationReason = 0x04
	// RevocationExpired means transport TTL or detach grace expired.
	RevocationExpired RevocationReason = 0x05
	// RevocationChannelDeleted means the voice channel was deleted.
	RevocationChannelDeleted RevocationReason = 0x06
	// RevocationAccessLost means the user lost access to the voice channel.
	RevocationAccessLost RevocationReason = 0x07
	// RevocationRevoked is the generic server-initiated revocation code.
	RevocationRevoked RevocationReason = RevocationBanned
)

// RevokedSessionSnapshot is the only state handed to RevocationHandler. It
// deliberately never contains the live Session: Session holds a sync.Mutex,
// replay window and token bucket, so copying it would trigger copylocks and
// would be semantically wrong.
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

// RevocationCleanup is the best-effort work that must run after the session
// has already been made inactive and removed from the Manager indexes. Calling
// it may wait for an in-flight UDP Send and perform a UDP notification; callers
// must keep it outside control-plane locks and may dispatch it to a bounded
// worker.
type RevocationCleanup func()

// SessionSendDrain waits until all Send operations that claimed a session
// before its removal have completed. It performs no network I/O and is safe to
// call only after the caller has released any application/coordinator lock.
type SessionSendDrain func()

// ExpiryHandler receives sessions that expired naturally and were removed by
// Get, Send, SessionIDByUser or Purge. It runs outside Manager and Session
// locks on the goroutine that discovered the expiry, so it must be
// non-blocking. Natural expiry rejects new Sends through active=false but does
// not wait for pre-reserved writes because it has no notification ordering.
// Explicit Delete, InvalidateUser and preemption do not emit expiry callbacks.
type ExpiryHandler func(userID int64, sessionID [16]byte)

// ExpiryBarrierHandler receives a natural-expiry callback together with the
// removed session's send barrier. The callback must enqueue the work and the
// eventual teardown must drain before publishing the authority removal.
type ExpiryBarrierHandler func(userID int64, sessionID [16]byte, drain SessionSendDrain)

// SessionInfo is the result of a successful ActivatePrepared call: the session
// id and, in encrypted mode, the one-time master key for the caller's
// negotiation response.
type SessionInfo struct {
	ID               [16]byte
	UserID           int64
	Encrypted        bool
	MasterKey        []byte // nil in plaintext mode
	ExpiresAt        int64  // Unix milliseconds at creation time; slides with traffic
	ReplacedPrevious bool   // whether activation preempted an active session
}

// SessionSnapshot is immutable diagnostic state for one session. It never
// exposes transport keys, budgets, replay state, mutexes, or a live Session.
type SessionSnapshot struct {
	ID            [16]byte
	UserID        int64
	DeviceID      string
	CreatedAt     int64
	ExpiresAt     int64
	Encrypted     bool
	RemotePresent bool
}

// PreparedSession owns a fully allocated but unpublished session for exactly
// one Manager. It is safe to discard on any control-plane failure because it
// has not changed indexes; successful ActivatePrepared consumes it, and a
// different Manager always rejects it to preserve clock and limit ownership.
type PreparedSession struct {
	mu      sync.Mutex
	owner   *Manager
	session *Session
	info    SessionInfo
	used    bool
}

// Info returns the unpublished session negotiation result. The returned master
// key slice is copied so callers cannot mutate the one-time response material
// retained by PreparedSession before activation.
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

// Session is one user's active voice session. Mutable state (ExpiresAt,
// remote, rxReplay, rxBudget, sendSeq) is guarded by mu; the UDP server keeps
// every critical section short and never performs encryption, packet
// assembly, WriteTo or callbacks while holding it.
type Session struct {
	ID                 [16]byte
	UserID             int64
	DeviceID           string
	CreatedAt          int64 // Unix milliseconds
	ExpiresAt          int64 // last valid packet time + SessionTTL, sliding
	encrypted          bool
	c2sAEAD            cipher.AEAD
	s2cAEAD            cipher.AEAD
	rxBudget           *TokenBucket
	remote             *net.UDPAddr
	pendingRemote      *net.UDPAddr
	pendingToken       [PathTokenSize]byte
	pendingHasToken    bool
	pendingSentAt      time.Time
	pendingLastProbeAt time.Time
	pendingRxBytes     int64
	pendingTxBytes     int64
	lastRTTProbeAt     time.Time
	rxReplay           *ReplayWindow
	sendSeq            uint64
	active             bool
	mu                 sync.Mutex
	sendMu             sync.Mutex
}

// expiryBarrier retains the send ordering barrier after natural expiry removes
// a session from the Manager indexes. The expiry callback and a later staged
// application lookup may both claim the same barrier; sync.Once makes that
// handoff safe while allowing either path to release the retained session.
type expiryBarrier struct {
	manager *Manager
	id      [16]byte
	session *Session
	once    sync.Once
}

// drain releases the removed session's in-flight sends once and then lets the
// Manager forget the retained barrier. It is safe for the expiry worker and a
// staged application lookup to call concurrently.
func (b *expiryBarrier) drain() {
	if b == nil {
		return
	}
	b.once.Do(func() {
		drainSessionSends(b.session)
		b.manager.clearExpiryBarrier(b.id, b)
	})
}

// Manager is the in-memory session registry. mu protects only the table
// structure (the id map plus the user -> active-session index); per-session
// mutable state is protected by Session.mu. Lock order is always
// Manager -> Session; code holding Session.mu must never acquire Manager.mu.
type Manager struct {
	mu              sync.Mutex
	sessions        map[[16]byte]*Session
	byUser          map[int64][16]byte
	now             func() time.Time
	limits          Limits
	onRevoke        RevocationHandler
	onExpire        ExpiryHandler
	onExpireBarrier ExpiryBarrierHandler
	expiryBarriers  map[[16]byte]*expiryBarrier
}

// NewManager returns an empty Manager with default limits. The clock is
// injectable for deterministic tests; production callers pass time.Now.
func NewManager(now func() time.Time) *Manager {
	m, _ := NewManagerWithLimits(now, DefaultLimits())
	return m
}

// NewManagerWithLimits returns an empty Manager with explicit transport
// budgets. SessionPacketsPerSec and SessionBurst must be positive.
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
// revocation notifications. It must be installed before the manager is
// exposed to requests; it may be nil when notifications are not wired.
func (m *Manager) SetRevocationHandler(handler RevocationHandler) {
	m.mu.Lock()
	m.onRevoke = handler
	m.mu.Unlock()
}

// SetExpiryHandler installs the callback for naturally expired sessions. It
// must be installed before the manager is exposed to requests; it may be nil.
func (m *Manager) SetExpiryHandler(handler ExpiryHandler) {
	m.mu.Lock()
	m.onExpire = handler
	m.onExpireBarrier = nil
	m.mu.Unlock()
}

// SetExpiryBarrierHandler installs the natural-expiry callback that carries a
// send barrier for exact control-plane teardown. It replaces the legacy expiry
// callback and must be installed before the manager is exposed to requests.
func (m *Manager) SetExpiryBarrierHandler(handler ExpiryBarrierHandler) {
	m.mu.Lock()
	m.onExpireBarrier = handler
	m.onExpire = nil
	m.mu.Unlock()
}

// nowMillis samples the manager clock as a Unix millisecond timestamp.
func (m *Manager) nowMillis() int64 {
	return m.now().UnixMilli()
}

// Prepare performs every fallible session allocation without publishing it to
// the Manager. The caller must later pass the result to ActivatePrepared.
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
	// ExpiresAt is mutable after the session is published, so snapshot it
	// under Session.mu before insertion. This also orders the response read
	// before any future UDP traffic updates it.
	sess.mu.Lock()
	expiresAt := sess.ExpiresAt
	sess.mu.Unlock()

	return &PreparedSession{owner: m, session: sess, info: SessionInfo{ID: id, UserID: userID, Encrypted: encrypted, MasterKey: masterKey, ExpiresAt: expiresAt}}, nil
}

// ActivationCleanup performs the old-session best-effort UDP notification after
// the old session's send barrier has been drained. It is safe to call once; a
// nil function represents a successful activation that replaced no live session.
type ActivationCleanup func()

// ActivatePreparedStaged publishes prepared when the user's current session
// matches expectedOldID. A nil expectation permits unconditional preemption. It
// returns send-drain and notification work instead of waiting or performing UDP
// notification while a caller may still hold an application lock.
func (m *Manager) ActivatePreparedStaged(prepared *PreparedSession, expectedOldID *[16]byte) (SessionInfo, SessionSendDrain, ActivationCleanup, error) {
	return m.activatePreparedStaged(prepared, expectedOldID, false)
}

// ActivatePreparedStagedAfterNaturalExpiry publishes prepared when the
// expected session was already removed by natural expiry. The missing expected
// session is accepted atomically, while a different live session still fails
// the precondition. Callers must have validated the application authority
// transition separately.
func (m *Manager) ActivatePreparedStagedAfterNaturalExpiry(prepared *PreparedSession, expectedOldID *[16]byte) (SessionInfo, SessionSendDrain, ActivationCleanup, error) {
	return m.activatePreparedStaged(prepared, expectedOldID, true)
}

// activatePreparedStaged performs the staged activation under one Manager
// critical section. allowMissingExpected is reserved for the natural-expiry
// handoff where UDP removed the old index before application cleanup ran.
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
	// Sample the clock at the Manager linearization point. Waiting for the
	// Manager lock is part of activation, so an older sample could install a
	// prepared session after its transport TTL had already elapsed.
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
	// Prepare allocates the session before the caller acquires the application
	// publication slot. If that wait crosses the transport TTL, do not install
	// a session whose deadline has already passed; the caller can retry while
	// the old application authority remains unchanged.
	prepared.session.mu.Lock()
	preparedExpired := prepared.session.expiredLocked(nowMS)
	prepared.session.mu.Unlock()
	if preparedExpired {
		m.mu.Unlock()
		prepared.mu.Unlock()
		return SessionInfo{}, nil, nil, ErrSessionExpired
	}
	// Mark used before publishing indexes. Every successful activation has one
	// linearization point, so a repeated call cannot deactivate and reinsert the
	// same live session.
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
		// Explicit replacement must drain an already-reserved Send even when the
		// session expired while that syscall was blocked. Expiry only suppresses
		// notification; it cannot release the write-order barrier.
		runRevocation(revocationWork{session: removedSession, reason: RevocationReplaced, handler: revokeHandler, notify: replaced})
	})
	return info, drain, cleanup, nil
}

// ActivatePrepared publishes prepared and immediately performs its old-session
// cleanup. Application code that holds a coordinator or StatePublication lock
// must use ActivatePreparedStaged and run the returned cleanup after unlocking.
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

// Get returns an immutable snapshot for id, or false if it is unknown or
// expired. It never exposes a live Session to callers outside this package.
func (m *Manager) Get(id [16]byte) (SessionSnapshot, bool) {
	sess, _, ok := m.getSessionStaged(id)
	if !ok {
		return SessionSnapshot{}, false
	}
	sess.mu.Lock()
	// getSessionStaged releases Manager.mu before returning the pointer, so an
	// explicit disconnect can deactivate this session in the meantime. Never
	// expose that inactive snapshot to callers that use Get as a live check.
	if !sess.active {
		sess.mu.Unlock()
		return SessionSnapshot{}, false
	}
	snap := SessionSnapshot{ID: sess.ID, UserID: sess.UserID, DeviceID: sess.DeviceID, CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt, Encrypted: sess.encrypted, RemotePresent: sess.remote != nil}
	sess.mu.Unlock()
	return snap, true
}

// GetStaged returns an immutable snapshot and, when natural expiry removed the
// session either during this lookup or earlier, a send barrier for the caller
// to run before publishing a dependent control-plane transition. The barrier
// is separate from the non-blocking expiry callback so application code can
// preserve audio-before-authority ordering without making the UDP read path
// wait.
func (m *Manager) GetStaged(id [16]byte) (SessionSnapshot, SessionSendDrain, bool) {
	sess, drain, ok := m.getSessionStaged(id)
	if !ok {
		return SessionSnapshot{}, drain, false
	}
	sess.mu.Lock()
	if !sess.active {
		sess.mu.Unlock()
		// A concurrent natural expiry may have removed sess between
		// getSessionStaged releasing Manager.mu and this check; recover its
		// retained send barrier so staged callers keep audio-before-authority
		// ordering.
		return SessionSnapshot{}, m.pendingExpiryDrain(id), false
	}
	snap := SessionSnapshot{ID: sess.ID, UserID: sess.UserID, DeviceID: sess.DeviceID, CreatedAt: sess.CreatedAt, ExpiresAt: sess.ExpiresAt, Encrypted: sess.encrypted, RemotePresent: sess.remote != nil}
	sess.mu.Unlock()
	return snap, nil, true
}

// getSession returns the live internal session for UDP operations. Expired
// entries are removed lazily; callers must not retain the result across an
// operation without checking Session.active under Session.mu.
func (m *Manager) getSession(id [16]byte) (*Session, bool) {
	sess, _, ok := m.getSessionStaged(id)
	return sess, ok
}

// getSessionStaged is the common lookup path for UDP operations and staged
// application lookups. On natural expiry it returns the removed session's send
// barrier while still invoking the configured expiry callback without waiting.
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

// SessionIDByUser returns the active session id for userID. It shares Get's
// lazy-expiry behavior: an expired entry is deleted and an ExpiryHandler, if
// installed, runs outside Manager/Session locks.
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

// InvalidateUser deletes every session registered to userID and returns how
// many table entries were removed. Active sessions produce one
// RevocationRevoked snapshot each; expired leftovers are removed silently.
// Kick, ban, account deletion and losing channel access all call this.
func (m *Manager) InvalidateUser(userID int64) int {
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

	// This always drains sendMu, including when the session expired or no UDP
	// callback is wired. Otherwise an already-blocked Send could write old audio
	// after this method returned. Only a still-active session may notify peers.
	runRevocation(revocationWork{session: sess, reason: RevocationRevoked, handler: handler, notify: active})
	return 1
}

// Delete removes the session named by id when it belongs to userID and waits
// for already-reserved sends before returning. A missing or expired session
// reports ErrSessionNotFound; a session owned by another user reports
// ErrSessionNotOwned. Voluntary deletion never emits a revocation notification.
func (m *Manager) Delete(id [16]byte, userID int64) error {
	drain, err := m.DeleteStaged(id, userID)
	if drain != nil {
		drain()
	}
	return err
}

// DeleteStaged removes the session named by id from the Manager indexes and
// returns a send barrier for the caller to run before publishing the matching
// control-plane teardown. It never emits a revocation notification.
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
// barrier before issuing the best-effort revocation notification. It is used
// when control-plane authority is lost; voluntary leave continues to use Delete
// and intentionally emits no revocation frame.
func (m *Manager) Revoke(id [16]byte, userID int64) error {
	cleanup, err := m.RevokeStaged(id, userID, RevocationRevoked)
	if cleanup != nil {
		cleanup()
	}
	return err
}

// RevokeStaged makes the exact session inactive and removes it from the
// Manager indexes synchronously, then returns the sendMu/UDP notification work
// embedding reason in the best-effort 0x05 REVOCATION datagram.
func (m *Manager) RevokeStaged(id [16]byte, userID int64, reason RevocationReason) (RevocationCleanup, error) {
	sess, active, handler, err := m.revokeStaged(id, userID)
	if sess == nil {
		if errors.Is(err, ErrSessionNotFound) {
			if drain := m.pendingExpiryDrain(id); drain != nil {
				return RevocationCleanup(func() { drain() }), err
			}
		}
		return nil, err
	}
	cleanup := m.revocationCleanup(sess, active, handler, reason)
	if !active {
		return cleanup, ErrSessionNotFound
	}
	return cleanup, nil
}

// RevokeStagedForPublication removes one exact session and returns separate
// send-drain and notification work embedding reason in the post-publication
// 0x05 REVOCATION datagram. Callers drain before publication and run cleanup
// after publication.
func (m *Manager) RevokeStagedForPublication(id [16]byte, userID int64, reason RevocationReason) (SessionSendDrain, RevocationCleanup, error) {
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
	cleanup := m.revocationCleanup(sess, active, handler, reason)
	if !active {
		return drain, cleanup, ErrSessionNotFound
	}
	return drain, cleanup, nil
}

// revokeStaged deactivates and removes one exact session without waiting for
// its send barrier. The returned session remains owned by the caller's staged
// drain/notification work after Manager indexes are cleared.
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
func (m *Manager) revocationCleanup(sess *Session, active bool, handler RevocationHandler, reason RevocationReason) RevocationCleanup {
	return RevocationCleanup(func() {
		runRevocation(revocationWork{session: sess, reason: reason, handler: handler, notify: active})
	})
}

// Purge is the only full-table scan entry point. It deletes every expired
// session without revocation notifications; the UDP server drives it from a
// 30s ticker. The UDP hot path never calls Purge.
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
// Callers must hold Manager.mu; the barrier is retained only when the staged
// callback is installed so a later application lookup can recover a callback
// that was already removed by UDP or Purge.
func (m *Manager) newExpiryDrainLocked(id [16]byte, session *Session) SessionSendDrain {
	drain := SessionSendDrain(func() { drainSessionSends(session) })
	if m.onExpireBarrier == nil {
		return drain
	}
	barrier := &expiryBarrier{manager: m, id: id, session: session}
	m.expiryBarriers[id] = barrier
	return barrier.drain
}

// pendingExpiryDrain returns a previously queued natural-expiry barrier for an
// exact teardown operation. The returned barrier remains safe if the expiry
// worker claims it concurrently.
func (m *Manager) pendingExpiryDrain(id [16]byte) SessionSendDrain {
	m.mu.Lock()
	drain := m.pendingExpiryDrainLocked(id)
	m.mu.Unlock()
	return drain
}

// pendingExpiryDrainLocked returns a previously queued natural-expiry barrier
// for a staged application lookup. Callers must hold Manager.mu.
func (m *Manager) pendingExpiryDrainLocked(id [16]byte) SessionSendDrain {
	if barrier := m.expiryBarriers[id]; barrier != nil {
		return barrier.drain
	}
	return nil
}

// clearExpiryBarrier drops a completed natural-expiry barrier if it is still
// the entry for id. It never waits while holding Manager.mu.
func (m *Manager) clearExpiryBarrier(id [16]byte, barrier *expiryBarrier) {
	m.mu.Lock()
	if current := m.expiryBarriers[id]; current == barrier {
		delete(m.expiryBarriers, id)
	}
	m.mu.Unlock()
}

// Len returns the current number of table entries, including not-yet-purged
// expired sessions. It is intended for diagnostics and tests.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// deleteLocked removes id from the table and the user index. Callers must
// hold m.mu and must not hold Session.mu.
func (m *Manager) deleteLocked(id [16]byte, userID int64) {
	delete(m.sessions, id)
	if current, ok := m.byUser[userID]; ok && current == id {
		delete(m.byUser, userID)
	}
}

// expiredLocked reports whether the session deadline has passed. Callers must
// hold Session.mu.
func (s *Session) expiredLocked(nowMS int64) bool {
	return nowMS >= s.ExpiresAt
}

// touchLocked slides the deadline to now + SessionTTL. Callers must hold
// Session.mu.
func (s *Session) touchLocked(nowMS int64) {
	s.ExpiresAt = nowMS + SessionTTL.Milliseconds()
}

// deactivateLocked makes a removed session reject every future receive and
// send reservation. Callers hold s.mu before removing it from Manager indexes.
func (s *Session) deactivateLocked() {
	s.active = false
}

// cryptoSnapshot copies the c2s AEAD handle and mode out of the session. The
// AEAD instance is immutable after session creation, so no key bytes are
// copied; the UDP read loop uses it outside Session.mu for decryption.
func (s *Session) cryptoSnapshot() (encrypted bool, c2sAEAD cipher.AEAD) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.encrypted, s.c2sAEAD
}

// acceptPacket runs replay, TTL slide and remote learning in one short
// critical section. Semantic validation (heartbeat shape, speaker_id,
// registered channel, flags) happens before this call, so invalid packets can
// never extend TTL or move the remote address.
type receiveDecision uint8

const (
	receiveAccepted receiveDecision = iota
	receiveDroppedReplay
	receiveDroppedRateLimit
	receiveDroppedInactive
)

// pathChallengePlan describes one s2c PATH_CHALLENGE datagram to transmit
// outside Session.mu after acceptPacket validates an inbound packet.
type pathChallengePlan struct {
	remote    *net.UDPAddr
	token     [PathTokenSize]byte
	encrypted bool
	s2cAEAD   cipher.AEAD
}

// acceptPacket atomically validates liveness, replay and authenticated rate
// budget before advancing the replay window or driving return-routability path
// validation.
//
// Returns:
//   - decision: accepted / replay / rate-limited / inactive
//   - challenge: non-nil when an s2c PATH_CHALLENGE should be sent
//   - pongRemote: non-nil when an immediate s2c PONG should echo a validated-path PING
//   - confirmedRemote: non-nil when an immediate s2c PATH_CONFIRMED should ack PATH_RESPONSE
//   - rtt: measured path validation RTT when validated is true
//   - validated: true when PATH_RESPONSE matched pendingToken and promoted s.remote
func (s *Session) acceptPacket(seq uint64, now time.Time, remote *net.UDPAddr, datagramBytes int, controlOp ControlOp, controlPayload []byte) (decision receiveDecision, challenge *pathChallengePlan, pongRemote *net.UDPAddr, confirmedRemote *net.UDPAddr, rtt time.Duration, validated bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.active {
		return receiveDroppedInactive, nil, nil, nil, 0, false
	}
	if !s.rxReplay.WouldAccept(seq) {
		return receiveDroppedReplay, nil, nil, nil, 0, false
	}
	if !s.rxBudget.TakeAt(now) {
		return receiveDroppedRateLimit, nil, nil, nil, 0, false
	}
	accepted, advanced := s.rxReplay.Accept(seq)
	if !accepted {
		panic("protocol: replay window changed while session lock held")
	}
	s.touchLocked(now.UnixMilli())

	if remote == nil {
		return receiveAccepted, nil, nil, nil, 0, false
	}

	if controlOp == ControlOpBye {
		if s.remote != nil && sameUDPAddr(s.remote, remote) {
			s.remote = nil
		}
		if s.pendingRemote != nil && sameUDPAddr(s.pendingRemote, remote) {
			s.pendingRemote = nil
			s.pendingHasToken = false
			s.pendingRxBytes = 0
			s.pendingTxBytes = 0
			s.pendingLastProbeAt = time.Time{}
		}
		return receiveAccepted, nil, nil, nil, 0, false
	}

	if controlOp == ControlOpPathResponse {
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
			s.lastRTTProbeAt = now
			return receiveAccepted, nil, nil, cloneUDPAddr(confirmed), measured, true
		}
		return receiveAccepted, nil, nil, nil, 0, false
	}

	// Already validated path: reply PONG immediately to PING, expire any stuck
	// pending probe after pathPendingTimeout, and trigger periodic RTT probes
	// on any valid packet (speaking or silent).
	if s.remote != nil && sameUDPAddr(s.remote, remote) {
		if s.pendingHasToken && now.Sub(s.pendingSentAt) >= pathPendingTimeout {
			s.pendingHasToken = false
			s.pendingRemote = nil
			s.pendingRxBytes = 0
			s.pendingTxBytes = 0
			s.pendingLastProbeAt = time.Time{}
		}
		var pong *net.UDPAddr
		if controlOp == ControlOpPing {
			pong = cloneUDPAddr(s.remote)
		}
		if !s.pendingHasToken && (s.lastRTTProbeAt.IsZero() || now.Sub(s.lastRTTProbeAt) >= pathRTTProbeInterval) {
			var token [PathTokenSize]byte
			if _, err := rand.Read(token[:]); err == nil {
				s.pendingRemote = cloneUDPAddr(s.remote)
				s.pendingToken = token
				s.pendingHasToken = true
				s.pendingSentAt = now
				s.pendingLastProbeAt = now
				s.pendingRxBytes = int64(datagramBytes)
				s.pendingTxBytes = int64(MinControlPacketSize(s.encrypted) + PathTokenSize)
				s.lastRTTProbeAt = now
				return receiveAccepted, &pathChallengePlan{
					remote:    cloneUDPAddr(s.remote),
					token:     token,
					encrypted: s.encrypted,
					s2cAEAD:   s.s2cAEAD,
				}, pong, nil, 0, false
			}
		}
		return receiveAccepted, nil, pong, nil, 0, false
	}

	// Migration only follows high-water advancement once a path is validated so
	// late in-window packets from an old NAT mapping never trigger rollback.
	if s.remote != nil && !advanced {
		return receiveAccepted, nil, nil, nil, 0, false
	}

	if s.pendingRemote == nil || !sameUDPAddr(s.pendingRemote, remote) {
		var token [PathTokenSize]byte
		if _, err := rand.Read(token[:]); err != nil {
			return receiveAccepted, nil, nil, nil, 0, false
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

	challengeSize := int64(MinControlPacketSize(s.encrypted) + PathTokenSize)
	if (s.pendingLastProbeAt.IsZero() || now.Sub(s.pendingLastProbeAt) >= pathChallengeCooldown) && s.pendingTxBytes+challengeSize <= s.pendingRxBytes*pathAmplificationFactor {
		s.pendingTxBytes += challengeSize
		s.pendingLastProbeAt = now
		s.pendingSentAt = now
		return receiveAccepted, &pathChallengePlan{
			remote:    cloneUDPAddr(s.pendingRemote),
			token:     s.pendingToken,
			encrypted: s.encrypted,
			s2cAEAD:   s.s2cAEAD,
		}, nil, nil, 0, false
	}
	return receiveAccepted, nil, nil, nil, 0, false
}

// reserveControlSendSeq allocates the next s2c sequence for a control frame
// (such as PATH_CHALLENGE) directed to an explicit address without requiring
// s.remote to be validated yet.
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
// snapshots the s2c AEAD handle and remote for use outside the lock. The
// reservation is never rolled back, even if the subsequent WriteTo fails:
// reusing a seq would reuse a GCM nonce under the same key.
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
// holding Manager.mu. It drains sendMu even without a notification handler so
// removal is a Send barrier. A missing peer or exhausted sequence skips the
// best-effort callback because no valid UDP notification can be built.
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
// holding Manager.mu or Session.mu. The session must already be inactive so no
// new Send can pass reserveSendSeq after this barrier is released.
func drainSessionSends(session *Session) {
	if session == nil {
		return
	}
	session.sendMu.Lock()
	defer session.sendMu.Unlock()
}

// newRevokedSnapshotLocked captures everything needed for a best-effort
// revocation notification. Callers must hold Session.mu after sendMu has
// drained. The SendSeq reservation is never rolled back.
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

// cloneUDPAddr deep-copies a UDP address. ReadFrom's addr may alias kernel
// buffer memory, and snapshots must outlive the read buffer, so the IP slice
// is always copied.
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
