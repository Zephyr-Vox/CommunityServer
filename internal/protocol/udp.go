package protocol

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// InboundFrame is one validated c2s media frame handed to the relay callback.
// Payload aliases the read-loop buffer (or the decrypted buffer): it is only
// valid for the duration of the callback, and an asynchronous consumer must
// copy it first.
type InboundFrame struct {
	UserID       int64
	SessionID    [16]byte
	ChannelType  uint8
	ChannelSeq   uint16
	TransportSeq uint64
	Payload      []byte
}

// FrameHandler receives validated c2s media frames. It runs on the UDP read
// goroutine, outside every lock, and must return promptly.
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
	StatsPongSent
	StatsPathConfirmedSent
	StatsByeReceived
)

// StatsSample is one transport observability sample.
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
	// ErrEmptyPayload reports a caller attempting to transmit an empty media frame.
	ErrEmptyPayload = errors.New("protocol: media payload must not be empty")
)

// UDPServer owns the datagram read loop, s2c Send path and control responses.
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

// SetFrameHandler installs the validated-media callback before Start.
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

// SetStatsHandler installs the non-blocking transport observability callback before Start.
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
// session lookup and before any session state is read.
func WithReceiveGate(gate func()) UDPOption {
	return func(s *UDPServer) {
		s.receiveGate = gate
	}
}

// NewUDPServer returns a UDP server bound to manager and registry.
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

// Start registers pc synchronously and starts the datagram read loop.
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
		_ = pc.Close()
		s.connMu.Lock()
		if s.conn == pc {
			s.conn = nil
		}
		s.connMu.Unlock()
		s.wg.Done()
	}()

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

// Close idempotently closes the served PacketConn and waits for the read loop.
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

// HandleRevocation adapts the UDPServer to RevocationHandler.
func (s *UDPServer) HandleRevocation(reason RevocationReason, snap RevokedSessionSnapshot) {
	_ = s.sendRevoked(reason, snap)
}

// Send encrypts and writes one s2c media frame (12B inner media header) for the
// target session. Empty payloads and control channel_type 0 are refused.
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

	if channelType == ControlChannelType {
		return fail(ErrChannelTypeReserved)
	}
	if speakerID <= 0 {
		return fail(ErrInvalidSpeakerID)
	}
	if !s.registry.Registered(channelType) {
		return fail(ErrChannelNotRegistered)
	}
	if len(payload) == 0 {
		return fail(ErrEmptyPayload)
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

	body := make([]byte, S2CMediaHeaderSize+len(payload))
	body[0] = channelType
	binary.BigEndian.PutUint16(body[1:3], channelSeq)
	body[3] = 0
	binary.BigEndian.PutUint64(body[4:12], uint64(speakerID))
	copy(body[S2CMediaHeaderSize:], payload)

	packet, err := buildBodyPacket(id, seq, encrypted, aead, body)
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

// sendControlFrame writes one s2c type-0 control frame to remote outside
// Session.mu while serializing s2c sequence writes through sendMu.
func (s *UDPServer) sendControlFrame(sess *Session, remote *net.UDPAddr, op ControlOp, payload []byte, successKind StatsKind) {
	if sess == nil || remote == nil {
		return
	}
	sess.sendMu.Lock()
	seq, encrypted, aead, err := sess.reserveControlSendSeq()
	if err != nil {
		sess.sendMu.Unlock()
		return
	}
	body := make([]byte, ControlHeaderSize+len(payload))
	body[0] = ControlChannelType
	body[1] = byte(op)
	copy(body[ControlHeaderSize:], payload)

	packet, err := buildBodyPacket(sess.ID, seq, encrypted, aead, body)
	if err != nil {
		sess.sendMu.Unlock()
		return
	}
	pc := s.packetConn()
	if pc == nil {
		sess.sendMu.Unlock()
		return
	}
	_, writeErr := pc.WriteTo(packet, remote)
	sess.sendMu.Unlock()
	if writeErr == nil && successKind != 0 {
		s.reportStats(StatsSample{
			Kind:      successKind,
			SessionID: sess.ID,
			UserID:    sess.UserID,
			Bytes:     len(packet),
		})
	}
}

// sendPathChallenge transmits one s2c 0x03 PATH_CHALLENGE control datagram.
func (s *UDPServer) sendPathChallenge(sess *Session, plan *pathChallengePlan) {
	if plan == nil {
		return
	}
	s.sendControlFrame(sess, plan.remote, ControlOpPathChallenge, plan.token[:], StatsPathChallengeSent)
}

// sendRevoked sends one best-effort 0x05 REVOCATION control datagram using the
// deleted session's snapshot.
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
	body := []byte{ControlChannelType, byte(ControlOpRevocation), byte(reason)}
	packet, err := buildBodyPacket(snap.ID, snap.SendSeq, snap.Encrypted, snap.S2CAEAD, body)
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

// StartPurge starts the background expiry sweep and returns a stop function.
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

// RunPurge drives the periodic expiry sweep until ctx is canceled.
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

// PurgeLoop consumes ticks until stop is closed.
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

// handleDatagram implements the ordered ZVX1 v1 read pipeline.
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
	var body []byte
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
		body = plaintext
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
		body = p[HeaderSize:]
	}

	frame, ok := parseC2SBody(body)
	if !ok || !s.validInboundFrame(frame, encrypted) {
		chType := uint8(0)
		if !frame.Control {
			chType = frame.StreamType
		}
		s.reportStats(StatsSample{
			Kind:        StatsDroppedChannel,
			SessionID:   sessionID,
			UserID:      sess.UserID,
			ChannelType: chType,
			Bytes:       len(p),
		})
		return
	}

	var controlOp ControlOp
	var controlPayload []byte
	if frame.Control {
		controlOp = frame.ControlOp
		controlPayload = frame.Payload
	}
	decision, challenge, pongRemote, confirmedRemote, rtt, validated := sess.acceptPacket(seq, now, udpAddr, len(p), controlOp, controlPayload)
	switch decision {
	case receiveDroppedReplay:
		s.reportStats(StatsSample{
			Kind:        StatsDroppedReplay,
			SessionID:   sessionID,
			UserID:      sess.UserID,
			ChannelType: frame.StreamType,
			Bytes:       len(p),
		})
		return
	case receiveDroppedRateLimit:
		s.reportStats(StatsSample{
			Kind:        StatsDroppedSessionRateLimit,
			SessionID:   sessionID,
			UserID:      sess.UserID,
			ChannelType: frame.StreamType,
			Bytes:       len(p),
		})
		return
	case receiveDroppedInactive:
		return
	}

	if pongRemote != nil {
		s.sendControlFrame(sess, pongRemote, ControlOpPong, frame.Payload, StatsPongSent)
	}
	if confirmedRemote != nil {
		s.sendControlFrame(sess, confirmedRemote, ControlOpPathConfirmed, nil, StatsPathConfirmedSent)
	}
	if challenge != nil {
		s.sendPathChallenge(sess, challenge)
	}

	if frame.Control {
		switch frame.ControlOp {
		case ControlOpPathResponse:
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
		case ControlOpBye:
			s.reportStats(StatsSample{
				Kind:         StatsByeReceived,
				SessionID:    sessionID,
				UserID:       sess.UserID,
				Bytes:        len(p),
				TransportSeq: seq,
			})
		case ControlOpPing:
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

	s.handlerMu.RLock()
	handler := s.onFrame
	s.handlerMu.RUnlock()
	if handler != nil {
		handler(InboundFrame{
			UserID:       sess.UserID,
			SessionID:    sessionID,
			ChannelType:  frame.StreamType,
			ChannelSeq:   frame.ChannelSeq,
			TransportSeq: seq,
			Payload:      frame.Payload,
		})
	}
	s.reportStats(StatsSample{
		Kind:         StatsFrameDelivered,
		SessionID:    sessionID,
		UserID:       sess.UserID,
		ChannelType:  frame.StreamType,
		Bytes:        len(p),
		TransportSeq: seq,
	})
}

// validInboundFrame enforces the c2s ZVX1 v1 legal-value table before replay,
// TTL, or path-validation state updates:
//
//   - control 0x01 PING: 8B client_ts_ms payload
//   - control 0x04 PATH_RESPONSE: 16B token payload
//   - control 0x06 BYE: 0B payload
//   - media stream_type 1..255: media_flags==0, registered stream, 1..=MaxPayload bytes
func (s *UDPServer) validInboundFrame(frame C2SFrame, encrypted bool) bool {
	if frame.Control {
		switch frame.ControlOp {
		case ControlOpPing:
			return len(frame.Payload) == PingPayloadSize
		case ControlOpPathResponse:
			return len(frame.Payload) == PathTokenSize
		case ControlOpBye:
			return len(frame.Payload) == 0
		default:
			return false
		}
	}
	if frame.MediaFlags != 0 {
		return false
	}
	if !s.registry.Registered(frame.StreamType) {
		return false
	}
	return len(frame.Payload) > 0 && len(frame.Payload) <= MaxPayload(encrypted)
}

// buildBodyPacket assembles a full datagram from the 30-byte outer header plus
// either raw body (plaintext) or AEAD ciphertext (encrypted).
func buildBodyPacket(sessionID [16]byte, seq uint64, encrypted bool, aead cipher.AEAD, body []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	maxBody := MaxPacketSize - HeaderSize
	if encrypted {
		maxBody -= TagSize
	}
	if len(body) > maxBody {
		return nil, ErrPayloadTooLarge
	}

	header := make([]byte, HeaderSize)
	putOuterHeader(header, sessionID, seq)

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
