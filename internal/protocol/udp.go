package protocol

import (
	"context"
	"crypto/cipher"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// InboundFrame is one validated c2s audio frame handed to the relay callback.
// Payload aliases the read-loop buffer (or the decrypted buffer): it is only
// valid for the duration of the callback, and an asynchronous consumer must
// copy it first.
//
// ChannelSeq is the source's per-channel uint16 modular counter. Relays pass
// it through unchanged instead of renumbering, so receivers can keep their
// own jitter buffer / loss statistics per (speaker_id, channel_type). Loss
// statistics are only meaningful within a 32768-packet window and callers
// must compare values modulo 2^16.
type InboundFrame struct {
	UserID       int64
	SessionID    [16]byte
	ChannelType  uint8
	ChannelSeq   uint16
	TransportSeq uint64
	Payload      []byte
}

// FrameHandler receives validated c2s audio frames. It runs on the UDP read
// goroutine, outside every lock, and must return promptly: UDP backpressure
// is packet loss, so a slow callback simply lets the kernel socket buffer
// drop datagrams.
type FrameHandler func(frame InboundFrame)

// StatsKind classifies one transport observability sample.
type StatsKind uint8

const (
	StatsPacketReceived StatsKind = iota + 1
	StatsDroppedMalformed
	StatsDroppedUnknownSession
	StatsDroppedGlobalIngress
	StatsDroppedSourceIngress
	StatsDroppedSourceTableFull
	StatsDroppedAuthentication
	StatsDroppedChannel
	StatsDroppedReplay
	StatsDroppedSessionRateLimit
	StatsHeartbeatReceived
	StatsFrameDelivered
	StatsSendSuccess
	StatsSendError
	StatsRevocationSent
	StatsRevocationError
	StatsPathChallengeSent
	StatsPathValidated
)

// StatsSample is one transport observability sample. The handler runs on the
// UDP read loop for received packets and must be non-blocking and allocation
// free if possible; metrics layers aggregate these samples.
type StatsSample struct {
	Kind         StatsKind
	SessionID    [16]byte
	UserID       int64
	ChannelType  uint8
	Bytes        int
	TransportSeq uint64
	RTT          time.Duration
}

// StatsHandler receives transport observability samples.
type StatsHandler func(sample StatsSample)

var (
	// ErrUDPServerStarted reports that a startup-only handler was changed after
	// the UDP read loop was published.
	ErrUDPServerStarted = errors.New("protocol: udp server already started")
	// ErrUDPServerClosed reports that a startup-only handler was changed after
	// the UDP server entered its terminal closed state.
	ErrUDPServerClosed = errors.New("protocol: udp server closed")
)

// UDPServer owns the datagram read loop, s2c Send path and best-effort
// revocation notifications. It never logs: every packet-level failure is
// silent by design (garbage datagrams must not be able to flood the log), and
// lifecycle errors are returned to the server boundary.
type UDPServer struct {
	manager      *Manager
	registry     *ChannelTypeRegistry
	onFrame      FrameHandler
	statsHandler StatsHandler
	ingress      *IngressLimiter
	receiveGate  func()
	handlerMu    sync.RWMutex

	connMu  sync.Mutex
	conn    net.PacketConn
	started bool
	closed  bool

	wg sync.WaitGroup
}

// UDPOption configures a UDPServer.
type UDPOption func(*UDPServer)

// WithStatsHandler installs a non-blocking transport observability callback.
func WithStatsHandler(handler StatsHandler) UDPOption {
	return func(s *UDPServer) {
		s.statsHandler = handler
	}
}

// SetFrameHandler installs the validated-media callback before Start. The
// callback is read under a short handler lock and invoked outside protocol
// locks; changing it after Start is rejected so startup wiring is immutable.
// It returns ErrUDPServerStarted after Start and ErrUDPServerClosed after
// Close.
func (s *UDPServer) SetFrameHandler(handler FrameHandler) error {
	if s == nil {
		return errors.New("protocol: nil udp server")
	}
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed {
		return ErrUDPServerClosed
	}
	if s.started {
		return ErrUDPServerStarted
	}
	s.handlerMu.Lock()
	s.onFrame = handler
	s.handlerMu.Unlock()
	return nil
}

// SetStatsHandler installs the non-blocking transport observability callback
// before Start. It shares the same startup barrier as SetFrameHandler and
// returns ErrUDPServerStarted or ErrUDPServerClosed when that barrier is gone.
func (s *UDPServer) SetStatsHandler(handler StatsHandler) error {
	if s == nil {
		return errors.New("protocol: nil udp server")
	}
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if s.closed {
		return ErrUDPServerClosed
	}
	if s.started {
		return ErrUDPServerStarted
	}
	s.handlerMu.Lock()
	s.statsHandler = handler
	s.handlerMu.Unlock()
	return nil
}

// WithReceiveGate installs a test synchronization callback immediately after
// session lookup and before any session state is read. It must be configured
// before Start and return promptly outside tests; production callers should
// leave it unset.
func WithReceiveGate(gate func()) UDPOption {
	return func(s *UDPServer) {
		s.receiveGate = gate
	}
}

// NewUDPServer returns a UDP server bound to manager and registry. ingress
// limits are enforced before header parsing and AEAD work. onFrame may be nil,
// in which case validated frames are still counted as delivered and their
// callback payload is discarded.
func NewUDPServer(manager *Manager, registry *ChannelTypeRegistry, onFrame FrameHandler, limits IngressLimits, opts ...UDPOption) (*UDPServer, error) {
	if manager == nil || registry == nil {
		return nil, errors.New("protocol: nil manager or registry")
	}
	ingress, err := NewIngressLimiter(limits, manager.now)
	if err != nil {
		return nil, err
	}
	s := &UDPServer{
		manager:  manager,
		registry: registry,
		onFrame:  onFrame,
		ingress:  ingress,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// Start registers pc synchronously and starts the datagram read loop on a new
// goroutine. The returned channel receives the final serve result and is never
// closed; it is buffered so a caller that only uses Close can ignore it.
// Blocking callers can simply read the returned channel.
//
// Registration happens before Start returns, so a subsequent Close can always
// find and close pc. A UDPServer accepts exactly one Start call: this removes
// both the "Close raced with an unregistered goroutine" and stale-restart
// failure modes by construction.
func (s *UDPServer) Start(pc net.PacketConn) (<-chan error, error) {
	if pc == nil {
		return nil, errors.New("protocol: nil packet conn")
	}
	if s.manager == nil || s.registry == nil {
		_ = pc.Close()
		return nil, errors.New("protocol: nil manager or registry")
	}

	s.connMu.Lock()
	if s.closed {
		s.connMu.Unlock()
		_ = pc.Close()
		return nil, net.ErrClosed
	}
	if s.started {
		s.connMu.Unlock()
		_ = pc.Close()
		return nil, errors.New("protocol: udp server already started")
	}
	// Seal before publishing the serving state: callers that observe Start's
	// successful return can no longer race a late channel registration.
	s.registry.Seal()
	s.started = true
	s.conn = pc
	s.wg.Add(1)
	s.connMu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		errCh <- s.serve(pc)
	}()
	return errCh, nil
}

// serve owns the registered read loop and its defer cleanup.
func (s *UDPServer) serve(pc net.PacketConn) error {
	defer func() {
		// Start transfers ownership of pc to the server. The read loop therefore
		// closes it on every exit path, including an unexpected ReadFrom error.
		_ = pc.Close()
		s.connMu.Lock()
		if s.conn == pc {
			s.conn = nil
		}
		s.connMu.Unlock()
		s.wg.Done()
	}()

	// Read into MaxPacketSize+1 so a datagram longer than the limit is
	// detectable: UDP ReadFrom truncates silently, and with a 1200-byte
	// buffer an oversized datagram would otherwise look exactly 1200 bytes
	// long. parseOuterHeader rejects the oversized copy.
	buf := make([]byte, MaxPacketSize+1)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || s.isClosed() {
				return nil
			}
			return err
		}
		s.handleDatagram(buf[:n], addr)
	}
}

// Close idempotently closes the served PacketConn and waits for the read
// goroutine to exit. It is safe to call before Start and repeatedly. Close is
// terminal: a closed UDPServer must not be restarted; construct a new one.
func (s *UDPServer) Close() error {
	s.connMu.Lock()
	s.closed = true
	pc := s.conn
	s.connMu.Unlock()

	if pc != nil {
		_ = pc.Close()
	}
	s.wg.Wait()
	return nil
}

// isClosed reports whether Close has made the server terminal.
func (s *UDPServer) isClosed() bool {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.closed
}

// reportStats delivers a transport sample when observability is configured.
func (s *UDPServer) reportStats(sample StatsSample) {
	s.handlerMu.RLock()
	handler := s.statsHandler
	s.handlerMu.RUnlock()
	if handler != nil {
		handler(sample)
	}
}

// HandleRevocation adapts the UDPServer to RevocationHandler. The callback is
// invoked by the Manager after the session has already been removed from the
// table, which is exactly why this path never goes through public Send.
func (s *UDPServer) HandleRevocation(reason RevocationReason, snap RevokedSessionSnapshot) {
	_ = s.sendRevoked(reason, snap)
}

// Send encrypts and writes one s2c audio frame for the target session. The
// caller (the future relay) supplies the speaker's snowflake user id and the
// source channel_seq verbatim; the server never renumbers channel sequences.
//
// The public API refuses channel_type 0: heartbeat / revocation frames have
// their own private sendRevoked path and must never be sent as audio.
func (s *UDPServer) Send(id [16]byte, channelType uint8, speakerID int64, channelSeq uint16, payload []byte) error {
	fail := func(err error) error {
		s.reportStats(StatsSample{
			Kind:        StatsSendError,
			SessionID:   id,
			ChannelType: channelType,
			Bytes:       len(payload),
		})
		return err
	}

	if channelType == HeartbeatChannelType {
		return fail(ErrChannelTypeReserved)
	}
	if speakerID <= 0 {
		return fail(ErrInvalidSpeakerID)
	}
	if !s.registry.Registered(channelType) {
		return fail(ErrChannelNotRegistered)
	}

	sess, ok := s.manager.getSession(id)
	if !ok {
		return fail(ErrSessionNotFound)
	}
	failWithUser := func(err error) error {
		s.reportStats(StatsSample{
			Kind:        StatsSendError,
			SessionID:   id,
			UserID:      sess.UserID,
			ChannelType: channelType,
			Bytes:       len(payload),
		})
		return err
	}
	sess.sendMu.Lock()
	seq, encrypted, aead, remote, err := sess.reserveSendSeq()
	if err != nil {
		sess.sendMu.Unlock()
		return failWithUser(err)
	}
	if remote == nil {
		sess.sendMu.Unlock()
		return failWithUser(ErrNoPeer)
	}
	if len(payload) > MaxPayload(encrypted) {
		sess.sendMu.Unlock()
		return failWithUser(ErrPayloadTooLarge)
	}

	packet, err := buildPacket(id, seq, encrypted, aead, ChannelHeader{
		ChannelType: channelType,
		ChannelSeq:  channelSeq,
		SpeakerID:   speakerID,
	}, payload)
	if err != nil {
		sess.sendMu.Unlock()
		return failWithUser(err)
	}
	pc := s.packetConn()
	if pc == nil {
		sess.sendMu.Unlock()
		return failWithUser(net.ErrClosed)
	}
	if _, err = pc.WriteTo(packet, remote); err != nil {
		sess.sendMu.Unlock()
		return failWithUser(err)
	}
	sess.sendMu.Unlock()
	s.reportStats(StatsSample{
		Kind:        StatsSendSuccess,
		SessionID:   id,
		UserID:      sess.UserID,
		ChannelType: channelType,
		Bytes:       len(packet),
	})
	return nil
}

// sendPathChallenge transmits one type-0 PATH_CHALLENGE control datagram to a
// candidate or validated peer address outside Session.mu while serializing s2c
// sequence writes through sendMu.
func (s *UDPServer) sendPathChallenge(sess *Session, plan *pathChallengePlan) {
	if sess == nil || plan == nil || plan.remote == nil {
		return
	}
	sess.sendMu.Lock()
	seq, encrypted, aead, err := sess.reserveControlSendSeq()
	if err != nil {
		sess.sendMu.Unlock()
		return
	}
	packet, err := buildPacket(sess.ID, seq, encrypted, aead, ChannelHeader{
		ChannelType: HeartbeatChannelType,
		Flags:       PathChallengeFlag,
	}, plan.token[:])
	if err != nil {
		sess.sendMu.Unlock()
		return
	}
	pc := s.packetConn()
	if pc == nil {
		sess.sendMu.Unlock()
		return
	}
	_, writeErr := pc.WriteTo(packet, plan.remote)
	sess.sendMu.Unlock()
	if writeErr == nil {
		s.reportStats(StatsSample{
			Kind:      StatsPathChallengeSent,
			SessionID: sess.ID,
			UserID:    sess.UserID,
			Bytes:     len(packet),
		})
	}
}

// sendRevoked sends one best-effort type 0 revocation notification using the
// deleted session's snapshot. There is no retry and no logging on failure:
// UDP may drop it anyway, and clients treat it only as UX, never as a
// security decision.
func (s *UDPServer) sendRevoked(reason RevocationReason, snap RevokedSessionSnapshot) error {
	fail := func(err error) error {
		s.reportStats(StatsSample{
			Kind:      StatsRevocationError,
			SessionID: snap.ID,
			UserID:    snap.UserID,
		})
		return err
	}
	if snap.Remote == nil {
		return fail(ErrNoPeer)
	}
	if snap.SendSeq == 0 {
		return fail(ErrSequenceExhausted)
	}
	packet, err := buildPacket(snap.ID, snap.SendSeq, snap.Encrypted, snap.S2CAEAD, ChannelHeader{}, []byte{byte(reason)})
	if err != nil {
		return fail(err)
	}
	pc := s.packetConn()
	if pc == nil {
		return fail(net.ErrClosed)
	}
	if _, err = pc.WriteTo(packet, snap.Remote); err != nil {
		return fail(err)
	}
	s.reportStats(StatsSample{
		Kind:      StatsRevocationSent,
		SessionID: snap.ID,
		UserID:    snap.UserID,
		Bytes:     len(packet),
	})
	return nil
}

// StartPurge starts the 30s background sweep and returns a stop function.
// Purge is the only full table scan; the datagram hot path never calls it.
// The stop function blocks until the sweep goroutine has exited, so shutdown
// can deterministically wait for it.
func (s *UDPServer) StartPurge(interval time.Duration) (stop func()) {
	if interval <= 0 {
		interval = PurgeInterval
	}
	ticker := time.NewTicker(interval)
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.PurgeLoop(interval, ticker.C, stopCh)
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			ticker.Stop()
			<-done
		})
	}
}

// RunPurge drives the periodic expiry sweep until ctx is canceled. The caller
// owns the goroutine, so process supervisors can track purge liveness and wait
// for it alongside the UDP read loop during shutdown.
func (s *UDPServer) RunPurge(ctx context.Context, interval time.Duration) error {
	if s == nil || ctx == nil {
		return errors.New("protocol: invalid purge runtime")
	}
	if interval <= 0 {
		interval = PurgeInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	s.PurgeLoop(interval, ticker.C, ctx.Done())
	return nil
}

// PurgeLoop consumes ticks until stop is closed. It is exported so tests can
// inject a chan time.Time and drive expiry deterministically without a real
// ticker.
func (s *UDPServer) PurgeLoop(interval time.Duration, ticks <-chan time.Time, stop <-chan struct{}) {
	for {
		select {
		case <-ticks:
			s.manager.Purge()
			s.ingress.Sweep(s.manager.now())
		case <-stop:
			return
		}
	}
}

// packetConn snapshots the currently served connection under connMu.
func (s *UDPServer) packetConn() net.PacketConn {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	return s.conn
}

// handleDatagram implements the ordered read pipeline:
//
//	UDP address -> global/source ingress -> outer header/sequence -> session
//	lookup -> AEAD authentication (when enabled) -> plaintext/channel parsing
//	-> channel semantics -> replay precheck + authenticated session budget +
//	touch/remote learning -> callback (audio) or consume (heartbeat).
//
// Encryption, parsing, WriteTo and callbacks all happen outside locks; the
// session mutex is only used for short snapshots and state updates.
func (s *UDPServer) handleDatagram(p []byte, addr net.Addr) {
	s.reportStats(StatsSample{Bytes: len(p), Kind: StatsPacketReceived})

	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok {
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedMalformed})
		return
	}
	addrIP, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedMalformed})
		return
	}
	now := s.manager.now()
	switch s.ingress.Allow(addrIP, now) {
	case IngressDroppedGlobal:
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedGlobalIngress})
		return
	case IngressDroppedSource:
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedSourceIngress})
		return
	case IngressDroppedTableFull:
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedSourceTableFull})
		return
	}

	sessionID, seq, ok := parseOuterHeader(p)
	if !ok {
		s.reportStats(StatsSample{Bytes: len(p), Kind: StatsDroppedMalformed})
		return
	}

	sess, ok := s.manager.getSession(sessionID)
	if !ok {
		s.reportStats(StatsSample{
			Kind:      StatsDroppedUnknownSession,
			SessionID: sessionID,
			Bytes:     len(p),
		})
		return
	}
	if s.receiveGate != nil {
		s.receiveGate()
	}

	encrypted, aead := sess.cryptoSnapshot()
	var ch ChannelHeader
	var payload []byte

	if encrypted {
		if aead == nil || len(p) < MinPacketSize(true) {
			s.reportStats(StatsSample{
				Kind:      StatsDroppedAuthentication,
				SessionID: sessionID,
				UserID:    sess.UserID,
				Bytes:     len(p),
			})
			return
		}
		plaintext, err := openWithAEAD(aead, seq, p[:HeaderSize], p[HeaderSize:])
		if err != nil {
			s.reportStats(StatsSample{
				Kind:      StatsDroppedAuthentication,
				SessionID: sessionID,
				UserID:    sess.UserID,
				Bytes:     len(p),
			})
			return
		}
		if ch, ok = parseChannelHeader(plaintext[:ChannelHeaderSize]); !ok {
			s.reportStats(StatsSample{
				Kind:      StatsDroppedChannel,
				SessionID: sessionID,
				UserID:    sess.UserID,
				Bytes:     len(p),
			})
			return
		}
		payload = plaintext[ChannelHeaderSize:]
	} else {
		if len(p) < MinPacketSize(false) {
			s.reportStats(StatsSample{
				Kind:      StatsDroppedMalformed,
				SessionID: sessionID,
				UserID:    sess.UserID,
				Bytes:     len(p),
			})
			return
		}
		body := p[HeaderSize:]
		if ch, ok = parseChannelHeader(body[:ChannelHeaderSize]); !ok {
			s.reportStats(StatsSample{
				Kind:      StatsDroppedChannel,
				SessionID: sessionID,
				UserID:    sess.UserID,
				Bytes:     len(p),
			})
			return
		}
		payload = body[ChannelHeaderSize:]
	}

	if !s.validInboundChannel(ch, payload, encrypted) {
		s.reportStats(StatsSample{
			Kind:        StatsDroppedChannel,
			SessionID:   sessionID,
			UserID:      sess.UserID,
			ChannelType: ch.ChannelType,
			Bytes:       len(p),
		})
		return
	}

	isPathResponse := ch.ChannelType == HeartbeatChannelType && ch.Flags == PathResponseFlag
	isHeartbeat := ch.ChannelType == HeartbeatChannelType && ch.Flags == 0
	decision, challenge, rtt, validated := sess.acceptPacket(seq, now, udpAddr, len(p), isPathResponse, isHeartbeat, payload)
	switch decision {
	case receiveDroppedReplay:
		s.reportStats(StatsSample{
			Kind:        StatsDroppedReplay,
			SessionID:   sessionID,
			UserID:      sess.UserID,
			ChannelType: ch.ChannelType,
			Bytes:       len(p),
		})
		return
	case receiveDroppedRateLimit:
		s.reportStats(StatsSample{Kind: StatsDroppedSessionRateLimit, SessionID: sessionID, UserID: sess.UserID, ChannelType: ch.ChannelType, Bytes: len(p)})
		return
	case receiveDroppedInactive:
		// A concurrent teardown won after getSession but before acceptPacket.
		// The removal already owns lifecycle observability, so this packet stays
		// silent rather than producing a second drop classification.
		return
	}
	if challenge != nil {
		s.sendPathChallenge(sess, challenge)
	}
	if isPathResponse {
		if validated {
			s.reportStats(StatsSample{
				Kind:         StatsPathValidated,
				SessionID:    sessionID,
				UserID:       sess.UserID,
				Bytes:        len(p),
				TransportSeq: seq,
				RTT:          rtt,
			})
		} else {
			s.reportStats(StatsSample{
				Kind:         StatsHeartbeatReceived,
				SessionID:    sessionID,
				UserID:       sess.UserID,
				Bytes:        len(p),
				TransportSeq: seq,
			})
		}
		return
	}
	if isHeartbeat {
		s.reportStats(StatsSample{
			Kind:         StatsHeartbeatReceived,
			SessionID:    sessionID,
			UserID:       sess.UserID,
			Bytes:        len(p),
			TransportSeq: seq,
		})
		return
	}

	s.handlerMu.RLock()
	handler := s.onFrame
	s.handlerMu.RUnlock()
	if handler != nil {
		handler(InboundFrame{
			UserID:       sess.UserID,
			SessionID:    sessionID,
			ChannelType:  ch.ChannelType,
			ChannelSeq:   ch.ChannelSeq,
			TransportSeq: seq,
			Payload:      payload,
		})
	}
	s.reportStats(StatsSample{
		Kind:         StatsFrameDelivered,
		SessionID:    sessionID,
		UserID:       sess.UserID,
		ChannelType:  ch.ChannelType,
		Bytes:        len(p),
		TransportSeq: seq,
	})
}

// validInboundChannel enforces the c2s half of the legal-value table before
// replay/TTL/path updates. Invalid packets never extend TTL and never drive
// path validation.
//
//   - type 0, flags 0: channel_seq/speaker_id 0 and empty payload (heartbeat)
//   - type 0, flags PathResponseFlag: channel_seq/speaker_id 0 and PathTokenSize payload
//   - type 1..255: flags 0, speaker_id 0, type registered, non-empty bounded payload
func (s *UDPServer) validInboundChannel(ch ChannelHeader, payload []byte, encrypted bool) bool {
	if ch.ChannelType == HeartbeatChannelType {
		if ch.ChannelSeq != 0 || ch.SpeakerID != 0 {
			return false
		}
		if ch.Flags == 0 {
			return len(payload) == 0
		}
		if ch.Flags == PathResponseFlag {
			return len(payload) == PathTokenSize
		}
		return false
	}
	if ch.Flags != 0 || ch.SpeakerID != 0 {
		return false
	}
	if !s.registry.Registered(ch.ChannelType) {
		return false
	}
	return len(payload) > 0 && len(payload) <= MaxPayload(encrypted)
}

// buildPacket assembles a full datagram: fixed outer header plus either
// channel subheader + raw payload (plaintext) or their AEAD ciphertext
// (encrypted). The complete outer header is authenticated as AAD in encrypted
// mode. Encrypted callers must pass an already-constructed cipher.AEAD for
// the direction key so the UDP hot path does not rebuild GCM per packet.
func buildPacket(sessionID [16]byte, seq uint64, encrypted bool, aead cipher.AEAD, ch ChannelHeader, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	if len(payload) > MaxPayload(encrypted) {
		return nil, ErrPayloadTooLarge
	}

	header := make([]byte, HeaderSize)
	putOuterHeader(header, sessionID, seq)

	body := make([]byte, ChannelHeaderSize+len(payload))
	putChannelHeader(body[:ChannelHeaderSize], ch)
	copy(body[ChannelHeaderSize:], payload)

	if !encrypted {
		packet := make([]byte, HeaderSize+len(body))
		copy(packet, header)
		copy(packet[HeaderSize:], body)
		return packet, nil
	}

	ciphertext, err := sealWithAEAD(aead, seq, header, body)
	if err != nil {
		return nil, err
	}
	packet := make([]byte, HeaderSize+len(ciphertext))
	copy(packet, header)
	copy(packet[HeaderSize:], ciphertext)
	return packet, nil
}
