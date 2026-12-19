package realtime

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

const (
	// MaxActiveControlConnections is the fixed v1 process-wide cap covering
	// both opening reservations and active WebSocket control connections.
	MaxActiveControlConnections = 4096
	// MaxControlConnectionsPerUser is the fixed v1 cap for one user's opening
	// and active WebSocket control connections.
	MaxControlConnectionsPerUser = 8
	// MaxControlConnectionsPerSource is the fixed v1 cap for one source IP's
	// opening and active WebSocket control connections.
	MaxControlConnectionsPerSource = 64

	// VoiceAuthorityAttached identifies a voice session owned by a live WS.
	VoiceAuthorityAttached = "attached"
	// VoiceAuthorityDetached identifies a voice session surviving an abnormal
	// WS disconnect during its detach grace window.
	VoiceAuthorityDetached = "detached"

	// DefaultVoiceDetachGrace is the v1 grace window during which a live UDP
	// session survives an abnormal WS disconnect awaiting same-device voice.attach.
	DefaultVoiceDetachGrace = 15 * time.Second

	maxRecentVoiceOutcomes = 8
)

var (
	// ErrInvalidConnection is returned when a caller supplies an invalid user,
	// login session, connection reference, lease, or connection transport.
	ErrInvalidConnection = errors.New("realtime: invalid control connection")
	// ErrControlConnectionLimit is returned before a connection becomes visible
	// when its global or per-user admission cap would be exceeded.
	ErrControlConnectionLimit = errors.New("realtime: control connection limit reached")
	// ErrSourceConnectionLimit is returned before a connection becomes visible
	// when the source IP has already reached its fixed active connection cap.
	ErrSourceConnectionLimit = errors.New("realtime: source control connection limit reached")
	// ErrConnectionAdmissionClosed is returned after shutdown begins and no new
	// opening control connection may be reserved.
	ErrConnectionAdmissionClosed = errors.New("realtime: control connection admission closed")
	// ErrConnectionNotOpening is returned when an opening reservation lost a
	// concurrent revocation race before it could become active.
	ErrConnectionNotOpening = errors.New("realtime: control connection is not opening")
	// ErrConnectionNotActive is returned when a lease operation names a closing
	// or missing connection generation.
	ErrConnectionNotActive = errors.New("realtime: control connection is not active")
	// ErrVoiceAuthorityPrecondition is returned when a staged voice transition
	// names an authority or control generation that is no longer current.
	ErrVoiceAuthorityPrecondition = errors.New("realtime: voice authority precondition failed")
)

// ConnectionState is the lifecycle state of one control connection.
type ConnectionState uint8

const (
	// ConnectionOpening is reserved by an authenticated handshake but does not
	// participate in presence or receive business frames.
	ConnectionOpening ConnectionState = iota + 1
	// ConnectionActive has completed the WebSocket upgrade and can receive its
	// first server frame through its write pump.
	ConnectionActive
	// ConnectionClosing has exactly one teardown owner and accepts no new work.
	ConnectionClosing
)

// ControlConnectionRef is the immutable identity used by all conditional
// teardown paths. Generation distinguishes a stale callback from a later
// connection, even if a future coordinator implementation reuses an ID.
type ControlConnectionRef struct {
	ControlConnectionID [16]byte
	UserID              int64
	Generation          uint64
	LoginSessionID      int64
	DeviceID            string
}

// IDHex returns the protocol representation of ControlConnectionID.
func (r ControlConnectionRef) IDHex() string {
	return hex.EncodeToString(r.ControlConnectionID[:])
}

// AuthLease is one active control connection's authenticated access-token
// expiry. Revision changes on every valid auth.update, making old timers no-op.
type AuthLease struct {
	Revision  uint64
	ExpiresAt int64
}

// VoiceSelfState carries a voice participant's voluntary microphone mute and
// speaker deafen preferences. SelfDeafened always implies SelfMuted.
type VoiceSelfState struct {
	SelfMuted    bool `json:"self_muted"`
	SelfDeafened bool `json:"self_deafened"`
}

// Normalized enforces the protocol invariant SelfDeafened => SelfMuted.
func (s VoiceSelfState) Normalized() VoiceSelfState {
	if s.SelfDeafened {
		s.SelfMuted = true
	}
	return s
}

// VoiceAuthority is the complete ephemeral authority tuple for a user's one
// voice membership. Every teardown must match all fields, including both
// generations, so a stale WS/UDP callback cannot remove a newer replacement,
// attach, or move.
type VoiceAuthority struct {
	UserID                   int64
	ChannelID                int64
	LoginSessionID           int64
	DeviceID                 string
	State                    string
	ControlConnectionID      [16]byte
	ConnectionGeneration     uint64
	VoiceSessionID           [16]byte
	VoiceAuthorityGeneration uint64
	JoinedAt                 int64
	DetachExpiresAt          int64
	SelfMuted                bool
	SelfDeafened             bool
}

// Valid reports whether a voice authority has every required identity field
// for its current attached or detached state.
func (a VoiceAuthority) Valid() bool {
	if a.UserID <= 0 || a.ChannelID <= 0 || a.VoiceSessionID == [16]byte{} || a.VoiceAuthorityGeneration == 0 || a.JoinedAt < 0 {
		return false
	}
	if a.SelfDeafened && !a.SelfMuted {
		return false
	}
	switch a.State {
	case VoiceAuthorityDetached:
		return a.ControlConnectionID == [16]byte{} && a.ConnectionGeneration == 0 && a.DetachExpiresAt > 0
	case "", VoiceAuthorityAttached:
		return a.ControlConnectionID != [16]byte{} && a.ConnectionGeneration > 0 && a.DetachExpiresAt == 0
	default:
		return false
	}
}

// VoiceAuthorityStage is an unpublished replacement or move. Stage creation
// validates only against a snapshot; Apply rechecks its exact preconditions
// while holding the coordinator user lock and is the sole runtime commit point.
type VoiceAuthorityStage struct {
	coordinator *ConnectionCoordinator
	owner       ControlConnectionRef
	expected    *VoiceAuthority
	channelID   int64
	prepared    *protocol.PreparedSession
	generation  uint64
	joinedAt    int64
	selfState   VoiceSelfState
}

// VoiceAuthorityStateStage is an unpublished in-place voluntary mute/deafen
// update on an already-attached voice authority. It keeps the UDP session and
// authority generation unchanged.
type VoiceAuthorityStateStage struct {
	coordinator *ConnectionCoordinator
	owner       ControlConnectionRef
	expected    VoiceAuthority
	selfState   VoiceSelfState
}

// VoiceAuthorityAttachStage is an unpublished same-device voice.attach claim
// transitioning a detached authority back to attached on owner, optionally
// reconciling voluntary mute/deafen state atomically on reattach.
type VoiceAuthorityAttachStage struct {
	coordinator *ConnectionCoordinator
	owner       ControlConnectionRef
	expected    VoiceAuthority
	generation  uint64
	selfState   *VoiceSelfState
}

// VoiceAuthorityCommit is the immutable work returned by a successful staged
// transition. Drain must run after the coordinator lock is released but before
// StatePublication; Cleanup is the best-effort notification work that may run
// after publication.
type VoiceAuthorityCommit struct {
	Previous *VoiceAuthority
	Current  VoiceAuthority
	Drain    protocol.SessionSendDrain
	Cleanup  protocol.ActivationCleanup
	Release  func()
}

// AccountTeardownPlan contains the state events and lifecycle actions needed
// when an account-wide mutation revokes a user's access. Events are included in
// the account mutation's candidate; BeforePublish runs after the database
// commit but before that candidate becomes visible, while AfterPublish runs
// after StatePublication releases its visibility boundary.
type AccountTeardownPlan struct {
	Events        []StateEventTemplate
	BeforePublish func(context.Context) error
	AfterPublish  func(context.Context) error
}

// ConnectionTransport accepts non-blocking terminal-close and forced-close
// requests. Its implementation owns normal socket writes; ForceClose exists
// only for a shutdown deadline that has already exhausted graceful delivery.
type ConnectionTransport interface {
	RequestClose(statusCode int, reason string)
	ForceClose()
}

// AuthRevocationTransport optionally delivers an authenticated terminal notice
// before its 4002 close. The coordinator uses it for login/session/account
// revocation while retaining compatibility with non-WebSocket test transports.
type AuthRevocationTransport interface {
	ConnectionTransport
	RequestAuthRevoked(reason string, statusCode int)
}

// VoiceAuthorityDeactivator receives the complete immutable authority tuple
// when its owning control connection closes or its detach timer expires.
type VoiceAuthorityDeactivator func(authority VoiceAuthority, reason string)

// VoiceAuthorityObserver receives a completed coordinator authority transition
// without coordinator locks. Implementations project the exact tuple into the
// immutable runtime StateStore and must treat stale transitions as no-ops.
type VoiceAuthorityObserver func(previous, current *VoiceAuthority, reason string)

// ConnectionReservation represents one opening control connection. It is safe
// to discard on an unsuccessful HTTP upgrade; Activate and Abort are both
// conditional and stale calls do not affect another connection.
type ConnectionReservation struct {
	coordinator *ConnectionCoordinator
	ref         ControlConnectionRef
}

// Ref returns the immutable connection identity allocated by ReserveConnect.
func (r *ConnectionReservation) Ref() ControlConnectionRef {
	if r == nil {
		return ControlConnectionRef{}
	}
	return r.ref
}

// Activate changes this reservation from opening to active, assigns its socket
// transport, and starts auth lease revision one at accessExpiresAt. A concurrent
// session/account revocation wins by making the reservation closing.
func (r *ConnectionReservation) Activate(transport ConnectionTransport, accessExpiresAt int64) (ControlConnectionRef, AuthLease, error) {
	if r == nil || r.coordinator == nil || transport == nil || accessExpiresAt <= 0 {
		return ControlConnectionRef{}, AuthLease{}, ErrInvalidConnection
	}
	return r.coordinator.activate(r.ref, transport, accessExpiresAt)
}

// Abort removes an opening reservation when the WebSocket upgrade fails. A
// reservation already marked closing is also removed because no transport was
// ever attached for a write-pump close request.
func (r *ConnectionReservation) Abort() {
	if r == nil || r.coordinator == nil {
		return
	}
	r.coordinator.abort(r.ref)
}

// ConnectionCoordinator is the sole owner of control-connection lifecycle
// state. It permits several active connections for one user while making every
// close source converge on one conditional opening/active -> closing transition.
// It never performs database work, socket I/O, or waits while holding a user
// lock.
type ConnectionCoordinator struct {
	indexMu sync.Mutex
	users   map[int64]*connectionUser

	admissionMu        sync.Mutex
	accepting          bool
	admitted           int
	sources            map[netip.Addr]int
	wg                 sync.WaitGroup
	voiceDetachGrace   atomic.Int64
	voiceAuthorityStop atomic.Pointer[voiceAuthorityStopValue]
	voiceObserver      atomic.Pointer[voiceAuthorityObserverValue]
	voiceProjection    atomic.Pointer[voiceAuthorityProjectionValue]
	closeObserver      atomic.Pointer[connectionCloseObserver]
	voiceRelayGates    *voiceRelayGateSet
}

type voiceAuthorityStopValue struct {
	stop VoiceAuthorityDeactivator
}

type voiceAuthorityObserverValue struct {
	observe VoiceAuthorityObserver
}

type voiceAuthorityProjectionValue struct {
	project VoiceAuthorityProjection
}

type connectionCloseObserver struct {
	observe func(ControlConnectionRef, bool)
}

type connectionUser struct {
	userID            int64
	mu                sync.Mutex
	refs              int
	connections       map[[16]byte]*connectionRecord
	nextGen           uint64
	admitted          int
	live              atomic.Int64
	voicePinned       atomic.Bool
	voice             *VoiceAuthority
	voiceTombstone    *voiceAuthorityTombstone
	voiceDetachTimer  *time.Timer
	voiceOutcomes     map[[16]byte]string
	voiceOutcomeOrder [][16]byte
	nextVoice         uint64
}

// updateVoicePinLocked keeps connectionUser pinned in the coordinator index
// while either a live/detached voice authority, an unpublished tombstone, or
// recent outcome history is retained. Caller must hold u.mu.
func (u *connectionUser) updateVoicePinLocked() {
	u.voicePinned.Store(u.voice != nil || u.voiceTombstone != nil)
}

// stopDetachTimerLocked cancels any armed detached-voice grace timer. Caller
// must hold u.mu.
func (u *connectionUser) stopDetachTimerLocked() {
	if u.voiceDetachTimer != nil {
		u.voiceDetachTimer.Stop()
		u.voiceDetachTimer = nil
	}
}

// recordVoiceOutcomeLocked stores a bounded recent terminal outcome ("expired"
// or "revoked") so a subsequent voice.attach can return the exact wire error.
// Caller must hold u.mu.
func (u *connectionUser) recordVoiceOutcomeLocked(sessionID [16]byte, outcome string) {
	if sessionID == [16]byte{} || outcome == "" {
		return
	}
	if u.voiceOutcomes == nil {
		u.voiceOutcomes = make(map[[16]byte]string, maxRecentVoiceOutcomes)
	}
	if _, exists := u.voiceOutcomes[sessionID]; !exists {
		if len(u.voiceOutcomeOrder) >= maxRecentVoiceOutcomes {
			oldest := u.voiceOutcomeOrder[0]
			u.voiceOutcomeOrder = u.voiceOutcomeOrder[1:]
			delete(u.voiceOutcomes, oldest)
		}
		u.voiceOutcomeOrder = append(u.voiceOutcomeOrder, sessionID)
	}
	u.voiceOutcomes[sessionID] = outcome
}

// voiceAuthorityTombstone records a coordinator teardown that has not yet
// necessarily reached the immutable StateStore projection.
type voiceAuthorityTombstone struct {
	authority VoiceAuthority
	reason    string
}

type connectionRecord struct {
	ref       ControlConnectionRef
	state     ConnectionState
	admitted  bool
	sourceIP  netip.Addr
	lease     AuthLease
	transport ConnectionTransport
}

type connectionClosePlan struct {
	transport          ConnectionTransport
	status             int
	reason             string
	voiceAuthority     *VoiceAuthority
	voiceNext          *VoiceAuthority
	voiceAuthorityStop VoiceAuthorityDeactivator
	voiceObserver      VoiceAuthorityObserver
	voiceReason        string
	authRevoked        bool
}

// NewConnectionCoordinator returns an empty connection lifecycle owner with
// admission enabled and the v1 15-second voice detach grace window.
func NewConnectionCoordinator() *ConnectionCoordinator {
	c := &ConnectionCoordinator{
		accepting:       true,
		users:           make(map[int64]*connectionUser),
		sources:         make(map[netip.Addr]int),
		voiceRelayGates: newVoiceRelayGateSet(),
	}
	c.voiceDetachGrace.Store(DefaultVoiceDetachGrace.Nanoseconds())
	return c
}

// SetVoiceDetachGrace overrides the detached voice grace duration. A zero or
// negative value disables detach grace and revokes immediately on disconnect.
func (c *ConnectionCoordinator) SetVoiceDetachGrace(grace time.Duration) {
	if c == nil {
		return
	}
	if grace < 0 {
		grace = 0
	}
	c.voiceDetachGrace.Store(grace.Nanoseconds())
}

// VoiceDetachGrace returns the currently configured detached voice grace window.
func (c *ConnectionCoordinator) VoiceDetachGrace() time.Duration {
	if c == nil {
		return 0
	}
	return time.Duration(c.voiceDetachGrace.Load())
}

// SetVoiceAuthorityDeactivator installs the exact-tuple teardown callback used
// by the application voice adapter. It must be configured before admission.
func (c *ConnectionCoordinator) SetVoiceAuthorityDeactivator(stop VoiceAuthorityDeactivator) {
	if c == nil {
		return
	}
	if stop == nil {
		c.voiceAuthorityStop.Store(nil)
		return
	}
	c.voiceAuthorityStop.Store(&voiceAuthorityStopValue{stop: stop})
}

// SetVoiceAuthorityObserver installs the immutable-state projection callback.
// It is invoked after a coordinator transition has released its user lock.
func (c *ConnectionCoordinator) SetVoiceAuthorityObserver(observer VoiceAuthorityObserver) {
	if c == nil {
		return
	}
	if observer == nil {
		c.voiceObserver.Store(nil)
		return
	}
	c.voiceObserver.Store(&voiceAuthorityObserverValue{observe: observer})
}

// SetVoiceAuthorityProjection installs the application hook used when an
// account-wide teardown must also remove channel membership and arm a temporary
// channel's empty timer. It must be configured before account mutations run.
func (c *ConnectionCoordinator) SetVoiceAuthorityProjection(projection VoiceAuthorityProjection) {
	if c == nil {
		return
	}
	if projection == nil {
		c.voiceProjection.Store(nil)
		return
	}
	c.voiceProjection.Store(&voiceAuthorityProjectionValue{project: projection})
}

// SetCloseObserver installs the runtime state callback invoked after a control
// connection is atomically marked closing and its terminal socket request has
// been queued. immediateOffline is true for voluntary 1000 / revoked 4002 /
// shutdown 4005 closures and false for abnormal disconnects that use presence
// grace.
func (c *ConnectionCoordinator) SetCloseObserver(observer func(ControlConnectionRef, bool)) {
	if c == nil {
		return
	}
	if observer == nil {
		c.closeObserver.Store(nil)
		return
	}
	c.closeObserver.Store(&connectionCloseObserver{observe: observer})
}

// ReserveConnect creates an opening connection reservation without source-IP
// accounting.
func (c *ConnectionCoordinator) ReserveConnect(userID, loginSessionID int64) (*ConnectionReservation, error) {
	return c.ReserveConnectWithOptions(userID, loginSessionID, "", netip.Addr{}, [16]byte{})
}

// ReserveConnectFrom creates an opening connection reservation under userID
// and sourceIP without replacing a prior connection.
func (c *ConnectionCoordinator) ReserveConnectFrom(userID, loginSessionID int64, sourceIP netip.Addr) (*ConnectionReservation, error) {
	return c.ReserveConnectWithOptions(userID, loginSessionID, "", sourceIP, [16]byte{})
}

// ReserveConnectWithOptions creates an opening connection reservation under
// userID, loginSessionID, deviceID, and sourceIP. When replacesID names an
// existing non-closing connection belonging to the exact same (userID,
// loginSessionID), that half-open connection is atomically marked closing, its
// admission slot is freed immediately (so reconnect succeeds even at 8/8), and
// any voice authority it owned moves into detached grace awaiting voice.attach.
func (c *ConnectionCoordinator) ReserveConnectWithOptions(userID, loginSessionID int64, deviceID string, sourceIP netip.Addr, replacesID [16]byte) (*ConnectionReservation, error) {
	if c == nil || userID <= 0 || loginSessionID <= 0 {
		return nil, ErrInvalidConnection
	}
	if sourceIP.IsValid() {
		sourceIP = sourceIP.Unmap()
	}
	id, err := randomControlConnectionID()
	if err != nil {
		return nil, err
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)

	var replacePlan connectionClosePlan
	var hasReplacePlan bool

	user.mu.Lock()
	if replacesID != [16]byte{} {
		if old := user.connections[replacesID]; old != nil && old.ref.UserID == userID && old.ref.LoginSessionID == loginSessionID && old.state != ConnectionClosing {
			replacePlan, hasReplacePlan = c.beginDisconnectLocked(user, old.ref, websocketCloseSync, "replaced", false)
			if hasReplacePlan {
				c.releaseAdmissionLocked(user, old)
			}
		}
	}
	if user.admitted >= MaxControlConnectionsPerUser {
		user.mu.Unlock()
		if hasReplacePlan {
			c.runClosePlan(replacePlan)
		}
		return nil, ErrControlConnectionLimit
	}
	if err := c.reserveAdmission(sourceIP); err != nil {
		user.mu.Unlock()
		if hasReplacePlan {
			c.runClosePlan(replacePlan)
		}
		return nil, err
	}
	user.admitted++
	user.nextGen++
	ref := ControlConnectionRef{
		ControlConnectionID: id,
		UserID:              userID,
		Generation:          user.nextGen,
		LoginSessionID:      loginSessionID,
		DeviceID:            deviceID,
	}
	user.connections[id] = &connectionRecord{
		ref:      ref,
		state:    ConnectionOpening,
		admitted: true,
		sourceIP: sourceIP,
	}
	user.live.Add(1)
	user.mu.Unlock()

	if hasReplacePlan {
		c.runClosePlan(replacePlan)
	}
	return &ConnectionReservation{coordinator: c, ref: ref}, nil
}

// AdmissionOpen reports whether shutdown has stopped new connection
// reservations.
func (c *ConnectionCoordinator) AdmissionOpen() bool {
	if c == nil {
		return false
	}
	c.admissionMu.Lock()
	defer c.admissionMu.Unlock()
	return c.accepting
}

// StopAdmission prevents every later ReserveConnect call from allocating an
// opening connection.
func (c *ConnectionCoordinator) StopAdmission() {
	if c == nil {
		return
	}
	c.admissionMu.Lock()
	c.accepting = false
	c.admissionMu.Unlock()
}

// Wait waits for every reservation admitted before StopAdmission to finish its
// read and write goroutines.
func (c *ConnectionCoordinator) Wait(ctx context.Context) error {
	if c == nil || ctx == nil {
		return ErrInvalidConnection
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ForceCloseAll closes all remaining transports without a close-frame wait.
func (c *ConnectionCoordinator) ForceCloseAll() {
	if c == nil {
		return
	}
	users := c.acquireAllUsers()
	for _, user := range users {
		transports := make([]ConnectionTransport, 0)
		user.mu.Lock()
		user.stopDetachTimerLocked()
		for _, record := range user.connections {
			if record.transport != nil {
				transports = append(transports, record.transport)
			}
		}
		user.mu.Unlock()
		for _, transport := range transports {
			transport.ForceClose()
		}
		c.releaseUser(user.userID, user)
	}
}

// activate assigns transport, makes ref active, and records its initial access
// lease only when the opening record still exactly matches.
func (c *ConnectionCoordinator) activate(ref ControlConnectionRef, transport ConnectionTransport, accessExpiresAt int64) (ControlConnectionRef, AuthLease, error) {
	if c == nil || !validConnectionRef(ref) || transport == nil || accessExpiresAt <= 0 {
		return ControlConnectionRef{}, AuthLease{}, ErrInvalidConnection
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state != ConnectionOpening {
		return ControlConnectionRef{}, AuthLease{}, ErrConnectionNotOpening
	}
	record.transport = transport
	record.state = ConnectionActive
	record.lease = AuthLease{Revision: 1, ExpiresAt: accessExpiresAt}
	return ref, record.lease, nil
}

// AuthLease returns ref's current lease while it is active.
func (c *ConnectionCoordinator) AuthLease(ref ControlConnectionRef) (AuthLease, bool) {
	if c == nil || !validConnectionRef(ref) {
		return AuthLease{}, false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state != ConnectionActive {
		return AuthLease{}, false
	}
	return record.lease, true
}

// LeaseActive reports whether ref still names an active connection with an
// unexpired lease at nowMillis.
func (c *ConnectionCoordinator) LeaseActive(ref ControlConnectionRef, nowMillis int64) bool {
	if c == nil || !validConnectionRef(ref) || nowMillis <= 0 {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	return record != nil && record.ref == ref && record.state == ConnectionActive && record.lease.ExpiresAt > nowMillis
}

// LeaseMatches reports whether expected is still the exact active auth lease
// for ref and remains unexpired.
func (c *ConnectionCoordinator) LeaseMatches(ref ControlConnectionRef, expected AuthLease, nowMillis int64) bool {
	if c == nil || !validConnectionRef(ref) || expected.Revision == 0 || expected.ExpiresAt <= nowMillis || nowMillis <= 0 {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	return record != nil && record.ref == ref && record.state == ConnectionActive && record.lease == expected
}

// RenewAuthLease replaces ref's expiry after auth.update revalidated the same
// user and login session.
func (c *ConnectionCoordinator) RenewAuthLease(ref ControlConnectionRef, accessExpiresAt, nowMillis int64) (AuthLease, error) {
	if c == nil || !validConnectionRef(ref) || accessExpiresAt <= 0 || nowMillis <= 0 {
		return AuthLease{}, ErrInvalidConnection
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state != ConnectionActive || record.lease.ExpiresAt <= nowMillis {
		return AuthLease{}, ErrConnectionNotActive
	}
	record.lease.Revision++
	record.lease.ExpiresAt = accessExpiresAt
	return record.lease, nil
}

// VoiceAuthority returns userID's current attached or detached voice authority
// as an independent copy.
func (c *ConnectionCoordinator) VoiceAuthority(userID int64) (VoiceAuthority, bool) {
	if c == nil || userID <= 0 {
		return VoiceAuthority{}, false
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voice == nil {
		return VoiceAuthority{}, false
	}
	return *user.voice, true
}

// RecentVoiceOutcome reports whether sessionID recently ended for userID with
// "expired" (detach_timeout / udp_timeout) or "revoked".
func (c *ConnectionCoordinator) RecentVoiceOutcome(userID int64, sessionID [16]byte) string {
	if c == nil || userID <= 0 || sessionID == [16]byte{} {
		return ""
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	return user.voiceOutcomes[sessionID]
}

// PendingVoiceAuthorityTombstone returns the exact authority transition that
// has been removed from the coordinator but may still be queued for immutable
// state publication.
func (c *ConnectionCoordinator) PendingVoiceAuthorityTombstone(userID int64) (VoiceAuthority, string, bool) {
	if c == nil || userID <= 0 {
		return VoiceAuthority{}, "", false
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voiceTombstone == nil {
		return VoiceAuthority{}, "", false
	}
	return user.voiceTombstone.authority, user.voiceTombstone.reason, true
}

// ClearPendingVoiceAuthorityTombstone removes only the matching teardown
// marker after a sequenced runtime command folds that pending teardown into
// its own StatePublication.
func (c *ConnectionCoordinator) ClearPendingVoiceAuthorityTombstone(authority VoiceAuthority) {
	c.clearPendingVoiceAuthorityTombstone(&authority)
}

func (c *ConnectionCoordinator) clearPendingVoiceAuthorityTombstone(authority *VoiceAuthority) {
	if c == nil || authority == nil {
		return
	}
	user := c.acquireUser(authority.UserID)
	defer c.releaseUser(authority.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voiceTombstone != nil && user.voiceTombstone.authority == *authority {
		user.voiceTombstone = nil
		user.updateVoicePinLocked()
	}
}

// ActiveConnection returns the current generation for controlConnectionID only
// when it belongs to userID and is active.
func (c *ConnectionCoordinator) ActiveConnection(userID int64, controlConnectionID [16]byte) (ControlConnectionRef, bool) {
	if c == nil || userID <= 0 || controlConnectionID == [16]byte{} {
		return ControlConnectionRef{}, false
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[controlConnectionID]
	if record == nil || record.state != ConnectionActive {
		return ControlConnectionRef{}, false
	}
	return record.ref, true
}

// StageVoiceReplacement validates a proposed voice replacement or same-owner
// channel move without changing runtime state.
func (c *ConnectionCoordinator) StageVoiceReplacement(owner ControlConnectionRef, expected *VoiceAuthority, channelID int64, prepared *protocol.PreparedSession, joinedAt int64, selfState VoiceSelfState) (*VoiceAuthorityStage, error) {
	if c == nil || !validConnectionRef(owner) || channelID <= 0 || joinedAt < 0 {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected != nil && (!expected.Valid() || expected.UserID != owner.UserID) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared == nil && expected == nil {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared != nil {
		info := prepared.Info()
		if info.ID == [16]byte{} || info.UserID != owner.UserID {
			return nil, ErrVoiceAuthorityPrecondition
		}
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared == nil && (expected.State == VoiceAuthorityDetached || expected.ControlConnectionID != owner.ControlConnectionID || expected.ConnectionGeneration != owner.Generation) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	return &VoiceAuthorityStage{
		coordinator: c,
		owner:       owner,
		expected:    cloneVoiceAuthority(expected),
		channelID:   channelID,
		prepared:    prepared,
		generation:  user.nextVoice + 1,
		joinedAt:    joinedAt,
		selfState:   selfState.Normalized(),
	}, nil
}

// StageVoiceStateUpdate validates an in-place voluntary mute/deafen update on
// owner's attached voice authority without mutating runtime state.
func (c *ConnectionCoordinator) StageVoiceStateUpdate(owner ControlConnectionRef, expected VoiceAuthority, selfState VoiceSelfState) (*VoiceAuthorityStateStage, error) {
	if c == nil || !validConnectionRef(owner) || !expected.Valid() || expected.UserID != owner.UserID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected.State == VoiceAuthorityDetached || expected.ControlConnectionID != owner.ControlConnectionID || expected.ConnectionGeneration != owner.Generation {
		return nil, ErrVoiceAuthorityPrecondition
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, &expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	return &VoiceAuthorityStateStage{
		coordinator: c,
		owner:       owner,
		expected:    expected,
		selfState:   selfState.Normalized(),
	}, nil
}

// ProposedAuthority returns the exact updated authority tuple that
// VoiceAuthorityStateStage.ApplyForPublicationWithGate will install.
func (s *VoiceAuthorityStateStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || !s.expected.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	proposed := s.expected
	normalized := s.selfState.Normalized()
	proposed.SelfMuted = normalized.SelfMuted
	proposed.SelfDeafened = normalized.SelfDeafened
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// ApplyForPublicationWithGate atomically updates the attached authority's
// voluntary mute/deafen flags while the caller holds the per-user relay gate.
func (s *VoiceAuthorityStateStage) ApplyForPublicationWithGate() (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, &s.expected) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	previous := cloneVoiceAuthority(user.voice)
	current := s.expected
	normalized := s.selfState.Normalized()
	current.SelfMuted = normalized.SelfMuted
	current.SelfDeafened = normalized.SelfDeafened
	user.voice = &current
	return VoiceAuthorityCommit{Previous: previous, Current: current}, nil
}

// StageVoiceAttach validates a same-device voice.attach claim for a currently
// detached authority without mutating runtime state. When selfState is non-nil,
// voluntary mute/deafen preferences are reconciled atomically on reattach.
func (c *ConnectionCoordinator) StageVoiceAttach(owner ControlConnectionRef, expected VoiceAuthority, selfState *VoiceSelfState) (*VoiceAuthorityAttachStage, error) {
	if c == nil || !validConnectionRef(owner) || !expected.Valid() || expected.UserID != owner.UserID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected.State != VoiceAuthorityDetached || expected.LoginSessionID != owner.LoginSessionID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, &expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	var clonedState *VoiceSelfState
	if selfState != nil {
		n := selfState.Normalized()
		clonedState = &n
	}
	return &VoiceAuthorityAttachStage{
		coordinator: c,
		owner:       owner,
		expected:    expected,
		generation:  user.nextVoice + 1,
		selfState:   clonedState,
	}, nil
}

// ProposedAuthority returns the exact attached authority tuple that
// VoiceAuthorityAttachStage.ApplyForPublicationWithGate will install.
func (s *VoiceAuthorityAttachStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || s.generation == 0 {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	proposed := s.expected
	proposed.State = VoiceAuthorityAttached
	proposed.ControlConnectionID = s.owner.ControlConnectionID
	proposed.ConnectionGeneration = s.owner.Generation
	proposed.VoiceAuthorityGeneration = s.generation
	proposed.DetachExpiresAt = 0
	if s.owner.DeviceID != "" {
		proposed.DeviceID = s.owner.DeviceID
	}
	if s.selfState != nil {
		proposed.SelfMuted = s.selfState.SelfMuted
		proposed.SelfDeafened = s.selfState.SelfDeafened
	}
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// ApplyForPublicationWithGate atomically transfers a detached authority back to
// s.owner while canceling its detach grace timer and applying any requested
// mute/deafen reconciliation.
func (s *VoiceAuthorityAttachStage) ApplyForPublicationWithGate(manager *protocol.Manager) (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || manager == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, &s.expected) || user.nextVoice+1 != s.generation {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	snapshot, ok := manager.Get(s.expected.VoiceSessionID)
	if !ok || snapshot.UserID != s.owner.UserID {
		return VoiceAuthorityCommit{}, protocol.ErrSessionExpired
	}
	previous := cloneVoiceAuthority(user.voice)
	user.stopDetachTimerLocked()
	user.nextVoice = s.generation
	current := s.expected
	current.State = VoiceAuthorityAttached
	current.ControlConnectionID = s.owner.ControlConnectionID
	current.ConnectionGeneration = s.owner.Generation
	current.VoiceAuthorityGeneration = s.generation
	current.DetachExpiresAt = 0
	if s.owner.DeviceID != "" {
		current.DeviceID = s.owner.DeviceID
	}
	if s.selfState != nil {
		current.SelfMuted = s.selfState.SelfMuted
		current.SelfDeafened = s.selfState.SelfDeafened
	}
	user.voice = &current
	user.voiceTombstone = nil
	user.updateVoicePinLocked()
	return VoiceAuthorityCommit{Previous: previous, Current: current}, nil
}

// ProposedAuthority returns the exact authority tuple that Apply will install.
func (s *VoiceAuthorityStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || s.channelID <= 0 || s.generation == 0 || s.joinedAt < 0 {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	var sessionID [16]byte
	if s.prepared != nil {
		info := s.prepared.Info()
		if info.ID == [16]byte{} || info.UserID != s.owner.UserID {
			return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
		}
		sessionID = info.ID
	} else if s.expected != nil {
		sessionID = s.expected.VoiceSessionID
	}
	normalized := s.selfState.Normalized()
	proposed := VoiceAuthority{
		UserID:                   s.owner.UserID,
		ChannelID:                s.channelID,
		LoginSessionID:           s.owner.LoginSessionID,
		DeviceID:                 s.owner.DeviceID,
		State:                    VoiceAuthorityAttached,
		ControlConnectionID:      s.owner.ControlConnectionID,
		ConnectionGeneration:     s.owner.Generation,
		VoiceSessionID:           sessionID,
		VoiceAuthorityGeneration: s.generation,
		JoinedAt:                 s.joinedAt,
		SelfMuted:                normalized.SelfMuted,
		SelfDeafened:             normalized.SelfDeafened,
	}
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// Apply commits the staged authority under the coordinator user lock.
func (s *VoiceAuthorityStage) Apply(manager *protocol.Manager) (VoiceAuthorityCommit, error) {
	commit, err := s.apply(manager, true, true)
	if err != nil {
		return VoiceAuthorityCommit{}, err
	}
	if commit.Drain != nil {
		commit.Drain()
	}
	if commit.Release != nil {
		commit.Release()
	}
	s.coordinator.notifyVoiceAuthority(commit.Previous, &commit.Current, "replaced")
	return commit, nil
}

// ApplyForPublication commits the staged authority without enqueueing the
// coordinator's asynchronous observer.
func (s *VoiceAuthorityStage) ApplyForPublication(manager *protocol.Manager, allowNaturalExpiry bool) (VoiceAuthorityCommit, error) {
	return s.apply(manager, allowNaturalExpiry, true)
}

// ApplyForPublicationWithGate commits the staged authority while the caller's
// per-user relay gate is already held.
func (s *VoiceAuthorityStage) ApplyForPublicationWithGate(manager *protocol.Manager, allowNaturalExpiry bool) (VoiceAuthorityCommit, error) {
	return s.apply(manager, allowNaturalExpiry, false)
}

func (s *VoiceAuthorityStage) apply(manager *protocol.Manager, allowNaturalExpiry, acquireRelay bool) (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	if s.prepared != nil && manager == nil {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	if s.prepared == nil && (manager == nil || s.expected == nil) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = s.coordinator.AcquireVoiceRelayGate(s.owner.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnError := acquireRelay
	defer func() {
		if acquireRelay && releaseOnError {
			releaseRelay()
		}
	}()
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, s.expected) || user.nextVoice+1 != s.generation {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}

	previous := cloneVoiceAuthority(user.voice)
	var sessionID [16]byte
	var drain protocol.SessionSendDrain
	var cleanup protocol.ActivationCleanup
	if s.prepared != nil {
		var expectedSessionID *[16]byte
		if s.expected != nil {
			id := s.expected.VoiceSessionID
			expectedSessionID = &id
		}
		var info protocol.SessionInfo
		var stagedDrain protocol.SessionSendDrain
		var stagedCleanup protocol.ActivationCleanup
		var err error
		if allowNaturalExpiry {
			info, stagedDrain, stagedCleanup, err = manager.ActivatePreparedStagedAfterNaturalExpiry(s.prepared, expectedSessionID)
		} else {
			info, stagedDrain, stagedCleanup, err = manager.ActivatePreparedStaged(s.prepared, expectedSessionID)
		}
		if err != nil {
			return VoiceAuthorityCommit{}, err
		}
		sessionID = info.ID
		drain = stagedDrain
		cleanup = stagedCleanup
		if previous != nil && previous.VoiceSessionID != sessionID {
			if allowNaturalExpiry {
				user.recordVoiceOutcomeLocked(previous.VoiceSessionID, "expired")
			} else {
				user.recordVoiceOutcomeLocked(previous.VoiceSessionID, "revoked")
			}
		}
	} else {
		snapshot, ok := manager.Get(s.expected.VoiceSessionID)
		if !ok || snapshot.UserID != s.owner.UserID {
			return VoiceAuthorityCommit{}, protocol.ErrSessionPrecondition
		}
		sessionID = s.expected.VoiceSessionID
	}
	user.stopDetachTimerLocked()
	user.nextVoice = s.generation
	normalized := s.selfState.Normalized()
	current := VoiceAuthority{
		UserID:                   s.owner.UserID,
		ChannelID:                s.channelID,
		LoginSessionID:           s.owner.LoginSessionID,
		DeviceID:                 s.owner.DeviceID,
		State:                    VoiceAuthorityAttached,
		ControlConnectionID:      s.owner.ControlConnectionID,
		ConnectionGeneration:     s.owner.Generation,
		VoiceSessionID:           sessionID,
		VoiceAuthorityGeneration: s.generation,
		JoinedAt:                 s.joinedAt,
		SelfMuted:                normalized.SelfMuted,
		SelfDeafened:             normalized.SelfDeafened,
	}
	user.voice = &current
	user.voiceTombstone = nil
	user.updateVoicePinLocked()
	releaseOnError = false
	var release func()
	if acquireRelay {
		release = releaseRelay
	}
	return VoiceAuthorityCommit{Previous: previous, Current: current, Drain: drain, Cleanup: cleanup, Release: release}, nil
}

// BeginVoiceDisconnect conditionally clears expected authority and deactivates
// its UDP session.
func (c *ConnectionCoordinator) BeginVoiceDisconnect(expected VoiceAuthority, manager *protocol.Manager) (VoiceAuthority, bool, error) {
	return c.BeginVoiceDisconnectReason(expected, manager, "revoked")
}

// BeginVoiceDisconnectReason conditionally clears one complete voice authority
// tuple and records the lifecycle reason for the ordered StatePublication.
func (c *ConnectionCoordinator) BeginVoiceDisconnectReason(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, error) {
	return c.beginVoiceDisconnectReason(expected, manager, reason, true)
}

// BeginVoiceDisconnectForPublication clears one exact authority and suppresses
// the asynchronous observer.
func (c *ConnectionCoordinator) BeginVoiceDisconnectForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	return c.beginVoiceDisconnectForPublication(expected, manager, reason, true)
}

// BeginVoiceDisconnectForPublicationWithGate clears one exact authority while
// the caller's relay gate is already held before StatePublication.
func (c *ConnectionCoordinator) BeginVoiceDisconnectForPublicationWithGate(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	return c.beginVoiceDisconnectForPublication(expected, manager, reason, false)
}

func (c *ConnectionCoordinator) beginVoiceDisconnectForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string, acquireRelay bool) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	if c == nil || !expected.Valid() {
		return VoiceAuthority{}, false, nil, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = c.AcquireVoiceRelayGate(expected.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnReturn := acquireRelay
	defer func() {
		if acquireRelay && releaseOnReturn {
			releaseRelay()
		}
	}()
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !sameVoiceAuthority(user.voice, &expected) {
		return VoiceAuthority{}, false, nil, nil
	}
	var drain protocol.SessionSendDrain
	if manager != nil {
		stagedDrain, err := manager.DeleteStaged(expected.VoiceSessionID, expected.UserID)
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			return VoiceAuthority{}, false, nil, err
		}
		drain = stagedDrain
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	if outcome := outcomeForReason(reason); outcome != "" {
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
	}
	user.voice = nil
	user.updateVoicePinLocked()
	returnDrain := func() {
		if drain != nil {
			drain()
		}
		if acquireRelay {
			releaseRelay()
		}
		releaseOnReturn = false
	}
	releaseOnReturn = false
	return removed, true, returnDrain, nil
}

// BeginVoiceRevokeForPublication clears one exact authority without the
// observer and returns staged UDP revocation cleanup.
func (c *ConnectionCoordinator) BeginVoiceRevokeForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	return c.beginVoiceRevokeForPublication(expected, manager, reason, true)
}

// BeginVoiceRevokeForPublicationWithGate clears one exact authority while the
// caller's relay gate is already held before StatePublication. Works for both
// attached and detached authorities so channel deletion and access loss revoke
// UDP at 0ms even during detach grace.
func (c *ConnectionCoordinator) BeginVoiceRevokeForPublicationWithGate(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	return c.beginVoiceRevokeForPublication(expected, manager, reason, false)
}

func (c *ConnectionCoordinator) beginVoiceRevokeForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string, acquireRelay bool) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	if c == nil || !expected.Valid() || manager == nil {
		return VoiceAuthority{}, false, nil, nil, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = c.AcquireVoiceRelayGate(expected.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnReturn := acquireRelay
	defer func() {
		if acquireRelay && releaseOnReturn {
			releaseRelay()
		}
	}()
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	sameSessionInChannel := user.voice != nil &&
		user.voice.VoiceSessionID == expected.VoiceSessionID &&
		user.voice.ChannelID == expected.ChannelID
	if !sameVoiceAuthority(user.voice, &expected) && !sameSessionInChannel {
		if user.voiceTombstone == nil || user.voiceTombstone.authority != expected {
			return VoiceAuthority{}, false, nil, nil, nil
		}
		drain, cleanup, err := manager.RevokeStagedForPublication(expected.VoiceSessionID, expected.UserID, VoiceRevocationReason(reason))
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			return VoiceAuthority{}, false, nil, nil, err
		}
		removed := user.voiceTombstone.authority
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
		user.voiceTombstone = nil
		user.updateVoicePinLocked()
		returnDrain := func() {
			if drain != nil {
				drain()
			}
			if acquireRelay {
				releaseRelay()
			}
			releaseOnReturn = false
		}
		releaseOnReturn = false
		return removed, true, returnDrain, cleanup, nil
	}
	drain, cleanup, err := manager.RevokeStagedForPublication(expected.VoiceSessionID, expected.UserID, VoiceRevocationReason(reason))
	if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
		return VoiceAuthority{}, false, nil, nil, err
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
	user.voice = nil
	user.updateVoicePinLocked()
	returnDrain := func() {
		if drain != nil {
			drain()
		}
		if acquireRelay {
			releaseRelay()
		}
		releaseOnReturn = false
	}
	releaseOnReturn = false
	return removed, true, returnDrain, cleanup, nil
}

func (c *ConnectionCoordinator) beginVoiceDisconnectReason(expected VoiceAuthority, manager *protocol.Manager, reason string, notify bool) (VoiceAuthority, bool, error) {
	if c == nil || !expected.Valid() {
		return VoiceAuthority{}, false, ErrVoiceAuthorityPrecondition
	}
	releaseRelay := c.AcquireVoiceRelayGate(expected.UserID)
	defer releaseRelay()
	user := c.acquireUser(expected.UserID)
	user.mu.Lock()
	if !sameVoiceAuthority(user.voice, &expected) {
		user.mu.Unlock()
		c.releaseUser(expected.UserID, user)
		return VoiceAuthority{}, false, nil
	}
	var drain protocol.SessionSendDrain
	if manager != nil {
		stagedDrain, err := manager.DeleteStaged(expected.VoiceSessionID, expected.UserID)
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			user.mu.Unlock()
			c.releaseUser(expected.UserID, user)
			return VoiceAuthority{}, false, err
		}
		drain = stagedDrain
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	if outcome := outcomeForReason(reason); outcome != "" {
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
	}
	user.voice = nil
	user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
	user.updateVoicePinLocked()
	user.mu.Unlock()
	c.releaseUser(expected.UserID, user)
	if drain != nil {
		drain()
	}
	if notify {
		c.notifyVoiceAuthority(&removed, nil, reason)
	}
	return removed, true, nil
}

// expireDetachedVoice runs when a detached authority's grace window elapses
// without a matching voice.attach. It matches the exact detached generation so
// an intervening attach, leave, or revoke makes the timer a harmless no-op.
func (c *ConnectionCoordinator) expireDetachedVoice(expected VoiceAuthority) {
	if c == nil || !expected.Valid() || expected.State != VoiceAuthorityDetached {
		return
	}
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	if !sameVoiceAuthority(user.voice, &expected) {
		user.mu.Unlock()
		return
	}
	removed := *user.voice
	user.voice = nil
	user.voiceDetachTimer = nil
	user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: "expired"}
	user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "expired")
	user.updateVoicePinLocked()
	plan := connectionClosePlan{
		reason:         "expired",
		voiceAuthority: &removed,
		voiceReason:    "expired",
	}
	if stop := c.voiceAuthorityStop.Load(); stop != nil {
		plan.voiceAuthorityStop = stop.stop
	}
	if observer := c.voiceObserver.Load(); observer != nil {
		plan.voiceObserver = observer.observe
	}
	user.mu.Unlock()
	c.runClosePlan(plan)
}

// ExpireAuthLease conditionally begins a 4001 close when expected is still the
// current lease and nowMillis has reached its expiry.
func (c *ConnectionCoordinator) ExpireAuthLease(ref ControlConnectionRef, expected AuthLease, nowMillis int64) bool {
	if c == nil || !validConnectionRef(ref) || expected.Revision == 0 || expected.ExpiresAt <= 0 || nowMillis < expected.ExpiresAt {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state != ConnectionActive || record.lease != expected {
		user.mu.Unlock()
		return false
	}
	plan, ok := c.beginDisconnectLocked(user, ref, websocketCloseExpired, "token_expired", false)
	user.mu.Unlock()
	c.runClosePlan(plan)
	if ok {
		c.notifyClosed(ref, false)
	}
	return ok
}

// BeginDisconnect changes ref from opening or active to closing. The first
// caller returns true and owns the terminal-close request; later or stale calls
// return false without disturbing a newer generation.
func (c *ConnectionCoordinator) BeginDisconnect(ref ControlConnectionRef, statusCode int, reason string) bool {
	if c == nil || !validConnectionRef(ref) {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	plan, ok := c.beginDisconnectLocked(user, ref, statusCode, reason, false)
	user.mu.Unlock()
	c.runClosePlan(plan)
	if ok {
		c.notifyClosed(ref, isImmediateOfflineClose(statusCode, reason))
	}
	return ok
}

// FinishDisconnect removes a connection already placed in closing.
func (c *ConnectionCoordinator) FinishDisconnect(ref ControlConnectionRef) {
	if c == nil || !validConnectionRef(ref) {
		return
	}
	c.finish(ref)
}

// DisconnectLoginSession marks every opening or active connection for one
// login session closing AND immediately revokes any detached voice authority
// belonging to that login session.
func (c *ConnectionCoordinator) DisconnectLoginSession(userID, loginSessionID int64, reason string) {
	if c == nil || userID <= 0 || loginSessionID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ref ControlConnectionRef) bool { return ref.LoginSessionID == loginSessionID },
		func(voiceLoginSessionID int64) bool { return voiceLoginSessionID == loginSessionID },
		false,
		false,
	)
}

// DisconnectUser marks every opening or active control connection of userID
// closing AND immediately revokes any detached voice authority.
func (c *ConnectionCoordinator) DisconnectUser(userID int64, reason string) {
	if c == nil || userID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ControlConnectionRef) bool { return true },
		func(int64) bool { return true },
		false,
		false,
	)
}

// DisconnectUserForPublication marks every opening or active control
// connection of userID closing and revokes any detached voice authority while
// assuming that the caller already holds userID's relay gate.
func (c *ConnectionCoordinator) DisconnectUserForPublication(userID int64, reason string) {
	if c == nil || userID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ControlConnectionRef) bool { return true },
		func(int64) bool { return true },
		true,
		true,
	)
}

// PrepareAccountTeardown removes the target user's runtime presence and voice
// authority from candidate, emitting channel.member.left strictly before
// voice.authority.updated per Protocol v1.
func (c *ConnectionCoordinator) PrepareAccountTeardown(userID int64, reason string, candidate *StateCandidate) (AccountTeardownPlan, error) {
	if c == nil || userID <= 0 || candidate == nil || candidate.Version() == nil {
		return AccountTeardownPlan{}, ErrInvalidConnection
	}
	var previous *VoiceAuthority
	if authority, ok := c.VoiceAuthority(userID); ok {
		previous = &authority
	} else if authority, ok := candidate.Version().VoiceAuthority(userID); ok {
		previous = &authority
	}
	if err := candidate.ClearPresence(userID); err != nil {
		return AccountTeardownPlan{}, err
	}
	if err := candidate.SetVoiceAuthority(userID, nil); err != nil {
		return AccountTeardownPlan{}, err
	}
	var events []StateEventTemplate
	var afterPublish func()
	if previous != nil {
		if projection := c.voiceProjection.Load(); projection != nil && projection.project != nil {
			membershipEvents, cleanup, projectionErr := projection.project(candidate, previous, nil, reason)
			if projectionErr != nil {
				return AccountTeardownPlan{}, projectionErr
			}
			events = append(events, membershipEvents...)
			afterPublish = cleanup
		}
	}
	authorityEvents, err := voiceAuthorityEventTemplates(previous, nil, reason)
	if err != nil {
		return AccountTeardownPlan{}, err
	}
	events = append(events, authorityEvents...)
	return AccountTeardownPlan{
		Events: events,
		AfterPublish: func(context.Context) error {
			if afterPublish != nil {
				afterPublish()
			}
			return nil
		},
		BeforePublish: func(context.Context) error {
			c.DisconnectUserForPublication(userID, reason)
			return nil
		},
	}, nil
}

// DisconnectAll marks every opening or active control connection closing and
// cancels any detached voice grace timers during graceful shutdown.
func (c *ConnectionCoordinator) DisconnectAll(statusCode int, reason string) {
	if c == nil {
		return
	}
	users := c.acquireAllUsers()
	for _, user := range users {
		plans := make([]connectionClosePlan, 0)
		refs := make([]ControlConnectionRef, 0)
		user.mu.Lock()
		for _, record := range user.connections {
			plan, ok := c.beginDisconnectLocked(user, record.ref, statusCode, reason, false)
			if ok {
				plans = append(plans, plan)
				refs = append(refs, record.ref)
			}
		}
		if user.voice != nil && user.voice.State == VoiceAuthorityDetached {
			user.stopDetachTimerLocked()
			removed := *user.voice
			user.voice = nil
			user.updateVoicePinLocked()
			plan := connectionClosePlan{reason: reason, voiceAuthority: &removed, voiceReason: reason}
			if stop := c.voiceAuthorityStop.Load(); stop != nil {
				plan.voiceAuthorityStop = stop.stop
			}
			plans = append(plans, plan)
		}
		user.mu.Unlock()
		for _, plan := range plans {
			c.runClosePlan(plan)
		}
		for _, ref := range refs {
			c.notifyClosed(ref, true)
		}
		c.releaseUser(user.userID, user)
	}
}

// State returns ref's current lifecycle state.
func (c *ConnectionCoordinator) State(ref ControlConnectionRef) (ConnectionState, bool) {
	if c == nil || !validConnectionRef(ref) {
		return 0, false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref {
		return 0, false
	}
	return record.state, true
}

// ActiveCount returns the number of admitted control sockets.
func (c *ConnectionCoordinator) ActiveCount() int {
	if c == nil {
		return 0
	}
	c.admissionMu.Lock()
	defer c.admissionMu.Unlock()
	return c.admitted
}

// UserActiveCount returns the number of active, non-closing control
// connections for userID.
func (c *ConnectionCoordinator) UserActiveCount(userID int64) int {
	if c == nil || userID <= 0 {
		return 0
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	count := 0
	for _, record := range user.connections {
		if record.state == ConnectionActive {
			count++
		}
	}
	return count
}

// SourceCount returns sourceIP's opening and active admission count.
func (c *ConnectionCoordinator) SourceCount(sourceIP netip.Addr) int {
	if c == nil || !sourceIP.IsValid() {
		return 0
	}
	c.admissionMu.Lock()
	defer c.admissionMu.Unlock()
	return c.sources[sourceIP.Unmap()]
}

// shouldDetachVoice reports whether closing the owning WS should move its live
// voice authority into the 15s detached grace window rather than revoking UDP.
func (c *ConnectionCoordinator) shouldDetachVoice(statusCode int, reason string, suppressVoiceObserver bool) bool {
	if suppressVoiceObserver || c.voiceDetachGrace.Load() <= 0 {
		return false
	}
	switch statusCode {
	case websocketCloseExpired, websocketCloseBackpressure, websocketCloseSync:
		return reason != "normal_closure"
	default:
		return false
	}
}

// isImmediateOfflineClose reports whether a close code/reason represents an
// intentional logout/close/revocation/shutdown that bypasses presence grace.
func isImmediateOfflineClose(statusCode int, reason string) bool {
	if reason == "normal_closure" {
		return true
	}
	switch statusCode {
	case 1000, websocketCloseShutdown, websocketCloseRevoked:
		return true
	default:
		return false
	}
}

// outcomeForReason classifies terminal voice reasons for voice.attach feedback.
func outcomeForReason(reason string) string {
	switch reason {
	case "left":
		return ""
	case "expired", "udp_timeout", "detach_timeout":
		return "expired"
	default:
		return "revoked"
	}
}

// beginDisconnectLocked claims one connection's teardown. Caller must hold
// user.mu. Abnormal disconnects detach the owned voice authority into the 15s
// grace window instead of destroying its live UDP session; voluntary closures,
// revocations, and shutdowns revoke UDP at 0ms.
func (c *ConnectionCoordinator) beginDisconnectLocked(user *connectionUser, ref ControlConnectionRef, statusCode int, reason string, suppressVoiceObserver bool) (connectionClosePlan, bool) {
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state == ConnectionClosing {
		return connectionClosePlan{}, false
	}
	record.state = ConnectionClosing
	plan := connectionClosePlan{transport: record.transport, status: statusCode, reason: reason}
	if user.voice != nil && user.voice.State != VoiceAuthorityDetached && user.voice.ControlConnectionID == ref.ControlConnectionID && user.voice.ConnectionGeneration == ref.Generation {
		if c.shouldDetachVoice(statusCode, reason, suppressVoiceObserver) {
			user.stopDetachTimerLocked()
			previous := cloneVoiceAuthority(user.voice)
			user.nextVoice++
			grace := time.Duration(c.voiceDetachGrace.Load())
			detached := *user.voice
			detached.State = VoiceAuthorityDetached
			detached.ControlConnectionID = [16]byte{}
			detached.ConnectionGeneration = 0
			detached.VoiceAuthorityGeneration = user.nextVoice
			detached.DetachExpiresAt = time.Now().Add(grace).UnixMilli()
			user.voice = &detached
			user.voiceDetachTimer = time.AfterFunc(grace, func() {
				c.expireDetachedVoice(detached)
			})
			user.updateVoicePinLocked()
			plan.voiceAuthority = previous
			plan.voiceNext = cloneVoiceAuthority(&detached)
			plan.voiceReason = "detached"
			if observer := c.voiceObserver.Load(); observer != nil {
				plan.voiceObserver = observer.observe
			}
		} else {
			user.stopDetachTimerLocked()
			removed := *user.voice
			if outcome := outcomeForReason(reason); outcome != "" {
				user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
			}
			plan.voiceAuthority = cloneVoiceAuthority(&removed)
			plan.voiceReason = reason
			if stop := c.voiceAuthorityStop.Load(); stop != nil {
				plan.voiceAuthorityStop = stop.stop
			}
			if !suppressVoiceObserver {
				user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
				if observer := c.voiceObserver.Load(); observer != nil {
					plan.voiceObserver = observer.observe
				}
			}
			user.voice = nil
			user.updateVoicePinLocked()
		}
	}
	return plan, true
}

func (c *ConnectionCoordinator) runClosePlan(plan connectionClosePlan) {
	c.runClosePlanWithGate(plan, false)
}

func (c *ConnectionCoordinator) runClosePlanWithGate(plan connectionClosePlan, relayGateHeld bool) {
	if plan.voiceAuthorityStop != nil && plan.voiceAuthority != nil {
		releaseRelay := func() {}
		if !relayGateHeld {
			releaseRelay = c.AcquireVoiceRelayGate(plan.voiceAuthority.UserID)
		}
		plan.voiceAuthorityStop(*plan.voiceAuthority, plan.reason)
		releaseRelay()
	}
	if plan.voiceObserver != nil {
		plan.voiceObserver(plan.voiceAuthority, plan.voiceNext, plan.voiceReason)
	}
	if plan.authRevoked {
		if transport, ok := plan.transport.(AuthRevocationTransport); ok {
			transport.RequestAuthRevoked(plan.reason, plan.status)
			return
		}
	}
	if plan.transport != nil {
		plan.transport.RequestClose(plan.status, plan.reason)
	}
}

func (c *ConnectionCoordinator) notifyVoiceAuthority(previous, current *VoiceAuthority, reason string) {
	if c == nil {
		return
	}
	if observer := c.voiceObserver.Load(); observer != nil && observer.observe != nil {
		observer.observe(cloneVoiceAuthority(previous), cloneVoiceAuthority(current), reason)
	}
}

func (c *ConnectionCoordinator) notifyClosed(ref ControlConnectionRef, immediateOffline bool) {
	if c == nil {
		return
	}
	if observer := c.closeObserver.Load(); observer != nil && observer.observe != nil {
		observer.observe(ref, immediateOffline)
	}
}

func (c *ConnectionCoordinator) disconnectMatchingWithGate(userID int64, reason string, match func(ControlConnectionRef) bool, matchDetachedVoice func(int64) bool, relayGateHeld, suppressVoiceObserver bool) {
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	plans := make([]connectionClosePlan, 0)
	refs := make([]ControlConnectionRef, 0)
	user.mu.Lock()
	for _, record := range user.connections {
		if match(record.ref) {
			plan, ok := c.beginDisconnectLocked(user, record.ref, websocketCloseRevoked, reason, suppressVoiceObserver)
			if ok {
				plan.authRevoked = true
				plans = append(plans, plan)
				refs = append(refs, record.ref)
			}
		}
	}
	// Security redline: revocation (logout/kick/ban/password_changed/delete)
	// must also revoke any matching detached voice session at 0ms.
	if user.voice != nil && user.voice.State == VoiceAuthorityDetached && matchDetachedVoice != nil && matchDetachedVoice(user.voice.LoginSessionID) {
		user.stopDetachTimerLocked()
		removed := *user.voice
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
		plan := connectionClosePlan{
			reason:         reason,
			voiceAuthority: cloneVoiceAuthority(&removed),
			voiceReason:    reason,
		}
		if stop := c.voiceAuthorityStop.Load(); stop != nil {
			plan.voiceAuthorityStop = stop.stop
		}
		if !suppressVoiceObserver {
			user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
			if observer := c.voiceObserver.Load(); observer != nil {
				plan.voiceObserver = observer.observe
			}
		}
		user.voice = nil
		user.updateVoicePinLocked()
		plans = append(plans, plan)
	}
	user.mu.Unlock()
	for _, plan := range plans {
		c.runClosePlanWithGate(plan, relayGateHeld)
	}
	for _, ref := range refs {
		c.notifyClosed(ref, true)
	}
}

func (c *ConnectionCoordinator) finish(ref ControlConnectionRef) {
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	if record != nil && record.ref == ref && record.state == ConnectionClosing {
		c.removeLocked(user, record)
	}
	user.mu.Unlock()
}

func (c *ConnectionCoordinator) abort(ref ControlConnectionRef) {
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	removed := false
	if record != nil && record.ref == ref && record.transport == nil {
		c.removeLocked(user, record)
		removed = true
	}
	user.mu.Unlock()
	if removed {
		c.notifyClosed(ref, false)
	}
}

func (c *ConnectionCoordinator) removeLocked(user *connectionUser, record *connectionRecord) {
	c.releaseAdmissionLocked(user, record)
	delete(user.connections, record.ref.ControlConnectionID)
	user.live.Add(-1)
	c.wg.Done()
}

func (c *ConnectionCoordinator) reserveAdmission(sourceIP netip.Addr) error {
	c.admissionMu.Lock()
	defer c.admissionMu.Unlock()
	if !c.accepting {
		return ErrConnectionAdmissionClosed
	}
	if c.admitted >= MaxActiveControlConnections {
		return ErrControlConnectionLimit
	}
	if sourceIP.IsValid() && c.sources[sourceIP] >= MaxControlConnectionsPerSource {
		return ErrSourceConnectionLimit
	}
	c.admitted++
	if sourceIP.IsValid() {
		c.sources[sourceIP]++
	}
	c.wg.Add(1)
	return nil
}

func (c *ConnectionCoordinator) releaseAdmissionLocked(user *connectionUser, record *connectionRecord) {
	if !record.admitted {
		return
	}
	record.admitted = false
	user.admitted--
	c.admissionMu.Lock()
	c.admitted--
	if record.sourceIP.IsValid() {
		c.sources[record.sourceIP]--
		if c.sources[record.sourceIP] == 0 {
			delete(c.sources, record.sourceIP)
		}
	}
	c.admissionMu.Unlock()
}

func (c *ConnectionCoordinator) acquireUser(userID int64) *connectionUser {
	c.indexMu.Lock()
	defer c.indexMu.Unlock()
	user := c.users[userID]
	if user == nil {
		user = &connectionUser{userID: userID, connections: make(map[[16]byte]*connectionRecord)}
		c.users[userID] = user
	}
	user.refs++
	return user
}

func (c *ConnectionCoordinator) acquireAllUsers() []*connectionUser {
	c.indexMu.Lock()
	defer c.indexMu.Unlock()
	users := make([]*connectionUser, 0, len(c.users))
	for _, user := range c.users {
		user.refs++
		users = append(users, user)
	}
	return users
}

func (c *ConnectionCoordinator) releaseUser(userID int64, user *connectionUser) {
	c.indexMu.Lock()
	defer c.indexMu.Unlock()
	user.refs--
	if user.refs == 0 && user.live.Load() == 0 && !user.voicePinned.Load() && c.users[userID] == user {
		delete(c.users, userID)
	}
}

func (u *connectionUser) connectionActiveLocked(ref ControlConnectionRef) bool {
	record := u.connections[ref.ControlConnectionID]
	return record != nil && record.ref == ref && record.state == ConnectionActive
}

func sameVoiceAuthority(left, right *VoiceAuthority) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func cloneVoiceAuthority(authority *VoiceAuthority) *VoiceAuthority {
	if authority == nil {
		return nil
	}
	copy := *authority
	return &copy
}

func validConnectionRef(ref ControlConnectionRef) bool {
	return ref.UserID > 0 && ref.Generation > 0 && ref.LoginSessionID > 0 && ref.ControlConnectionID != [16]byte{}
}

func randomControlConnectionID() ([16]byte, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, err
	}
	return id, nil
}
