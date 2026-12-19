package protocol_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

type blockingPacketConn struct {
	net.PacketConn
	mu        sync.Mutex
	blockNext bool
	started   chan struct{}
	release   chan struct{}
	writes    [][]byte
}

type failingPacketConn struct {
	err    error
	mu     sync.Mutex
	closes int
	closed bool
}

func (c *failingPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, c.err
}

func (c *failingPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, net.ErrClosed
	}
	return 0, nil
}

func (c *failingPacketConn) Close() error {
	c.mu.Lock()
	c.closes++
	c.closed = true
	c.mu.Unlock()
	return nil
}

func (c *failingPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (c *failingPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *failingPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failingPacketConn) SetWriteDeadline(time.Time) error { return nil }

func (c *failingPacketConn) CloseCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closes
}

func (c *blockingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), p...))
	block := c.blockNext
	if block {
		c.blockNext = false
		close(c.started)
	}
	c.mu.Unlock()
	if block {
		<-c.release
	}
	if c.PacketConn != nil {
		return c.PacketConn.WriteTo(p, addr)
	}
	return len(p), nil
}

func (c *blockingPacketConn) BlockNextWrite() {
	c.mu.Lock()
	c.blockNext = true
	c.mu.Unlock()
}

func (c *blockingPacketConn) Writes() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([][]byte(nil), c.writes...)
}

const (
	testMicChannelType          uint8 = 1
	testDesktopAudioChannelType uint8 = 2
)

type udpEnv struct {
	t        *testing.T
	clock    *testClock
	mgr      *protocol.Manager
	srv      *protocol.UDPServer
	pc       *net.UDPConn
	client   *net.UDPConn
	info     protocol.SessionInfo
	c2s, s2c []byte
	frames   chan protocol.InboundFrame
}

func newUDPEnv(t *testing.T, encrypted bool) *udpEnv {
	t.Helper()
	frames := make(chan protocol.InboundFrame, 2048)
	env := newUDPEnvWithHandler(t, encrypted, func(f protocol.InboundFrame) {
		frames <- f
	})
	env.frames = frames
	return env
}

func newUDPEnvWithHandler(t *testing.T, encrypted bool, onFrame protocol.FrameHandler, opts ...protocol.UDPOption) *udpEnv {
	t.Helper()
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(testDesktopAudioChannelType, protocol.Capabilities{Name: "desktop_audio"}); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(mgr, registry, onFrame, protocol.DefaultIngressLimits(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRevocationHandler(srv.HandleRevocation)

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	// Size the loopback receive buffer above the 600-packet burst test so
	// parallel -race runs do not lose datagrams in the kernel queue.
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	client, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	info, err := activateSession(t, mgr, 42, "dev-udp", encrypted)
	if err != nil {
		t.Fatal(err)
	}
	var c2s, s2c []byte
	if encrypted {
		c2s, s2c, err = protocol.DeriveDirectionKeys(info.ID, info.MasterKey)
		if err != nil {
			t.Fatal(err)
		}
	}
	return &udpEnv{
		t:      t,
		clock:  clock,
		mgr:    mgr,
		srv:    srv,
		pc:     pc,
		client: client,
		info:   info,
		c2s:    c2s,
		s2c:    s2c,
	}
}

// TestUDPServerRejectsHandlerMutationAfterClose verifies that Close is a
// terminal lifecycle transition for startup-only callback configuration.
func TestUDPServerRejectsHandlerMutationAfterClose(t *testing.T) {
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := srv.SetFrameHandler(func(protocol.InboundFrame) {}); !errors.Is(err, protocol.ErrUDPServerClosed) {
		t.Fatalf("SetFrameHandler after Close = %v, want ErrUDPServerClosed", err)
	}
	if err := srv.SetStatsHandler(func(protocol.StatsSample) {}); !errors.Is(err, protocol.ErrUDPServerClosed) {
		t.Fatalf("SetStatsHandler after Close = %v, want ErrUDPServerClosed", err)
	}
}

func defaultTestMediaHeader(streamType uint8, channelSeq uint16) protocol.MediaHeader {
	return protocol.MediaHeader{
		StreamType:  streamType,
		CodecID:     protocol.CodecIDOpus,
		PtimeMS:     20,
		MediaFlags:  0,
		StreamEpoch: 1,
		ChannelSeq:  channelSeq,
	}
}

func (e *udpEnv) sendMedia(seq uint64, streamType uint8, channelSeq uint16, payload []byte) {
	e.t.Helper()
	e.sendMediaHeader(seq, defaultTestMediaHeader(streamType, channelSeq), payload)
}

func (e *udpEnv) sendMediaWithFlags(seq uint64, streamType uint8, channelSeq uint16, flags uint8, payload []byte) {
	e.t.Helper()
	hdr := defaultTestMediaHeader(streamType, channelSeq)
	hdr.MediaFlags = flags
	e.sendMediaHeader(seq, hdr, payload)
}

func (e *udpEnv) sendMediaHeader(seq uint64, hdr protocol.MediaHeader, payload []byte) {
	e.t.Helper()
	packet, err := protocol.EncodeC2SMediaPacket(e.info.ID, seq, e.info.Encrypted, e.c2s, hdr, payload)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.client.Write(packet); err != nil {
		e.t.Fatal(err)
	}
}

func (e *udpEnv) sendControl(seq uint64, op protocol.ControlOp, payload []byte) {
	e.t.Helper()
	packet, err := protocol.EncodeControlPacket(e.info.ID, seq, e.info.Encrypted, e.c2s, op, payload)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.client.Write(packet); err != nil {
		e.t.Fatal(err)
	}
}

func (e *udpEnv) sendPing(seq uint64, tsMS uint64) {
	e.t.Helper()
	buf := make([]byte, protocol.PingPayloadSize)
	binary.BigEndian.PutUint64(buf, tsMS)
	e.sendControl(seq, protocol.ControlOpPing, buf)
}

func (e *udpEnv) waitFrame(timeout time.Duration) protocol.InboundFrame {
	e.t.Helper()
	select {
	case f := <-e.frames:
		return f
	case <-time.After(timeout):
		e.t.Fatal("timed out waiting for onFrame")
		return protocol.InboundFrame{}
	}
}

func (e *udpEnv) expectNoFrame(wait time.Duration) {
	e.t.Helper()
	select {
	case f := <-e.frames:
		e.t.Fatalf("unexpected frame: %+v", f)
	case <-time.After(wait):
	}
}

func (e *udpEnv) readClient(timeout time.Duration) (protocol.S2CFrame, uint64) {
	e.t.Helper()
	_ = e.client.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := e.client.Read(buf)
	if err != nil {
		e.t.Fatalf("client read: %v", err)
	}
	_, seq, frame, ok := protocol.DecodeS2CPacket(buf[:n], e.info.Encrypted, e.s2c)
	if !ok {
		e.t.Fatalf("decode s2c packet failed: %x", buf[:n])
	}
	return frame, seq
}

// validateUDPPath reads the server's PATH_CHALLENGE (16B token + 1B purpose=0),
// echoes the 16B token in PATH_RESPONSE on responseSeq, and waits for the
// server's PATH_CONFIRMED ack.
func validateUDPPath(t *testing.T, client *net.UDPConn, sessionID [16]byte, encrypted bool, c2s, s2c []byte, responseSeq uint64) {
	t.Helper()
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read PATH_CHALLENGE: %v", err)
	}
	_, _, frame, ok := protocol.DecodeS2CPacket(buf[:n], encrypted, s2c)
	if !ok || !frame.Control || frame.ControlOp != protocol.ControlOpPathChallenge || len(frame.Payload) != protocol.PathChallengePayloadSize || protocol.PathChallengePurpose(frame.Payload[protocol.PathTokenSize]) != protocol.PathPurposeValidate {
		t.Fatalf("unexpected path challenge packet: ok=%v frame=%+v", ok, frame)
	}
	resp, err := protocol.EncodeControlPacket(sessionID, responseSeq, encrypted, c2s, protocol.ControlOpPathResponse, frame.Payload[:protocol.PathTokenSize])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(resp); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("read PATH_CONFIRMED: %v", err)
	}
	_, _, confirmed, ok := protocol.DecodeS2CPacket(buf[:n], encrypted, s2c)
	if !ok || !confirmed.Control || confirmed.ControlOp != protocol.ControlOpPathConfirmed || len(confirmed.Payload) != 0 {
		t.Fatalf("unexpected path confirmed packet: ok=%v frame=%+v", ok, confirmed)
	}
}

// waitRemote completes PATH_CHALLENGE/PATH_RESPONSE/PATH_CONFIRMED on seq 2.
func (e *udpEnv) waitRemote(timeout time.Duration) {
	e.t.Helper()
	e.waitRemoteWithSeq(timeout, 2)
}

func (e *udpEnv) waitRemoteWithSeq(timeout time.Duration, responseSeq uint64) {
	e.t.Helper()
	validateUDPPath(e.t, e.client, e.info.ID, e.info.Encrypted, e.c2s, e.s2c, responseSeq)
}

func TestUDPEncryptedFrameAndSendRoundTrip(t *testing.T) {
	e := newUDPEnv(t, true)

	c2sHdr := protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 20, StreamEpoch: 3, ChannelSeq: 11}
	e.sendMediaHeader(1, c2sHdr, []byte("hello"))
	frame := e.waitFrame(2 * time.Second)
	if frame.UserID != 42 || frame.SessionID != e.info.ID || frame.Media != c2sHdr || frame.TransportSeq != 1 || !bytes.Equal(frame.Payload, []byte("hello")) {
		t.Fatalf("frame = %+v", frame)
	}
	e.waitRemoteWithSeq(2*time.Second, 2)

	s2cHdr := protocol.MediaHeader{StreamType: 2, CodecID: protocol.CodecIDOpus, PtimeMS: 40, StreamEpoch: 7, ChannelSeq: 0x4242}
	if err := e.srv.Send(e.info.ID, s2cHdr, 99, []byte("desktop")); err != nil {
		t.Fatal(err)
	}
	s2cFrame, seq := e.readClient(2 * time.Second)
	if s2cFrame.Control || s2cFrame.Media != s2cHdr || s2cFrame.SpeakerID != 99 || seq == 0 || !bytes.Equal(s2cFrame.Payload, []byte("desktop")) {
		t.Fatalf("s2c = %+v seq %d", s2cFrame, seq)
	}
}

func TestUDPEncryptedDropsTamperedAndInvalidChannelPackets(t *testing.T) {
	e := newUDPEnv(t, true)

	packet, err := protocol.EncodeC2SMediaPacket(e.info.ID, 2, true, e.c2s, defaultTestMediaHeader(1, 0), []byte("tamper"))
	if err != nil {
		t.Fatal(err)
	}
	packet[protocol.HeaderSize] ^= 1
	if _, err := e.client.Write(packet); err != nil {
		t.Fatal(err)
	}
	e.expectNoFrame(150 * time.Millisecond)

	e.sendMedia(3, 1, 0, []byte("ok"))
	if f := e.waitFrame(2 * time.Second); f.TransportSeq != 3 {
		t.Fatalf("frame after tamper = %+v", f)
	}

	// Non-zero media_flags, invalid codec/ptime, unknown stream types, and s2c-only control ops are dropped.
	e.sendMediaWithFlags(4, 1, 0, 1, []byte("bad-flags"))
	e.sendMedia(5, 9, 0, []byte("unknown"))
	e.sendControl(6, protocol.ControlOpPong, make([]byte, 8))
	e.sendMediaHeader(7, protocol.MediaHeader{StreamType: 1, CodecID: 2, PtimeMS: 20}, []byte("bad-codec"))
	e.sendMediaHeader(8, protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 15}, []byte("bad-ptime"))
	e.expectNoFrame(150 * time.Millisecond)

	e.sendMedia(9, 2, 77, []byte("desktop"))
	if f := e.waitFrame(2 * time.Second); f.Media.StreamType != 2 || f.Media.ChannelSeq != 77 {
		t.Fatalf("valid multichannel frame = %+v", f)
	}
}

func TestUDPPlaintextFrameAndSend(t *testing.T) {
	e := newUDPEnv(t, false)
	e.sendMedia(1, 1, 5, []byte("plain"))
	frame := e.waitFrame(2 * time.Second)
	if frame.UserID != 42 || frame.Media.StreamType != 1 || frame.Media.ChannelSeq != 5 || !bytes.Equal(frame.Payload, []byte("plain")) {
		t.Fatalf("plaintext frame = %+v", frame)
	}
	e.waitRemoteWithSeq(2*time.Second, 2)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(1, 9), 7, []byte("back")); err != nil {
		t.Fatal(err)
	}
	s2cFrame, seq := e.readClient(2 * time.Second)
	if s2cFrame.Control || s2cFrame.SpeakerID != 7 || s2cFrame.Media.ChannelSeq != 9 || seq == 0 || !bytes.Equal(s2cFrame.Payload, []byte("back")) {
		t.Fatalf("plaintext s2c = %+v %d", s2cFrame, seq)
	}
}

func TestUDPHeartbeatSemantics(t *testing.T) {
	e := newUDPEnv(t, false)

	// Valid PING passes replay, triggers path validation, and never reaches onFrame.
	e.sendPing(1, 4242)
	e.expectNoFrame(150 * time.Millisecond)
	e.waitRemoteWithSeq(2*time.Second, 2)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(1, 0), 1, []byte("after-ping")); err != nil {
		t.Fatalf("Send after ping: %v", err)
	}
	_, _ = e.readClient(2 * time.Second)

	// Duplicate seq and malformed PING length are rejected.
	e.sendPing(1, 4242)
	e.sendControl(3, protocol.ControlOpPing, []byte("short"))
	e.expectNoFrame(150 * time.Millisecond)

	// seq=0 is rejected at the outer header.
	raw := make([]byte, protocol.HeaderSize+protocol.ControlHeaderSize)
	copy(raw[:4], protocol.Magic)
	raw[4] = protocol.ProtocolVersion
	copy(raw[6:22], e.info.ID[:])
	if _, err := e.client.Write(raw); err != nil {
		t.Fatal(err)
	}
	e.expectNoFrame(150 * time.Millisecond)
}

func TestUDPRevocationNotifications(t *testing.T) {
	e := newUDPEnv(t, true)

	e.sendPing(1, 10)
	e.waitRemote(2 * time.Second)

	newInfo, err := activateSession(t, e.mgr, 42, "new-device", true)
	if err != nil {
		t.Fatal(err)
	}
	frame, seq := e.readClient(2 * time.Second)
	if !frame.Control || frame.ControlOp != protocol.ControlOpRevocation || seq == 0 || len(frame.Payload) != 1 || frame.Payload[0] != byte(protocol.RevocationReplaced) {
		t.Fatalf("replaced notification = %+v seq %d", frame, seq)
	}

	newC2s, newS2c, err := protocol.DeriveDirectionKeys(newInfo.ID, newInfo.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	oldInfo := e.info
	oldS2C := e.s2c
	e.info = newInfo
	e.c2s = newC2s
	e.s2c = newS2c
	e.sendPing(1, 20)
	e.waitRemote(2 * time.Second)
	if n := e.mgr.InvalidateUser(42, protocol.RevocationBanned); n != 1 {
		t.Fatalf("InvalidateUser = %d", n)
	}
	frame, seq = e.readClient(2 * time.Second)
	if !frame.Control || frame.ControlOp != protocol.ControlOpRevocation || seq == 0 || len(frame.Payload) != 1 || frame.Payload[0] != byte(protocol.RevocationBanned) {
		t.Fatalf("banned notification = %+v seq %d", frame, seq)
	}
	if oldInfo.ID == newInfo.ID || bytes.Equal(oldS2C, newS2c) {
		t.Fatal("preemption must replace both id and key")
	}

	// Revoke with explicit reason (kicked) and invalid reason 0 (normalized to auth_revoked).
	for _, tc := range []struct {
		pass protocol.RevocationReason
		want protocol.RevocationReason
	}{
		{protocol.RevocationKicked, protocol.RevocationKicked},
		{protocol.RevocationChannelDeleted, protocol.RevocationChannelDeleted},
		{protocol.RevocationReason(0), protocol.RevocationAuthRevoked},
	} {
		sessInfo, err := activateSession(t, e.mgr, 42, "dev-revoke", true)
		if err != nil {
			t.Fatal(err)
		}
		c2s, s2c, err := protocol.DeriveDirectionKeys(sessInfo.ID, sessInfo.MasterKey)
		if err != nil {
			t.Fatal(err)
		}
		e.info, e.c2s, e.s2c = sessInfo, c2s, s2c
		e.sendPing(1, 30)
		e.waitRemote(2 * time.Second)
		if err := e.mgr.Revoke(sessInfo.ID, 42, tc.pass); err != nil {
			t.Fatalf("Revoke(%v): %v", tc.pass, err)
		}
		gotFrame, gotSeq := e.readClient(2 * time.Second)
		if !gotFrame.Control || gotFrame.ControlOp != protocol.ControlOpRevocation || gotSeq == 0 || len(gotFrame.Payload) != 1 || gotFrame.Payload[0] != byte(tc.want) {
			t.Fatalf("Revoke(%v) wire frame = %+v seq %d, want reason %d", tc.pass, gotFrame, gotSeq, tc.want)
		}
	}
}

func TestUDPRemoteMigratesOnlyOnReplayAdvance(t *testing.T) {
	e := newUDPEnv(t, false)
	client2, err := net.DialUDP("udp4", nil, e.pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	e.sendMedia(1, 1, 0, []byte("from-1"))
	e.waitFrame(2 * time.Second)
	e.waitRemoteWithSeq(2*time.Second, 2)

	packet, err := protocol.EncodeC2SMediaPacket(e.info.ID, 5, false, nil, defaultTestMediaHeader(1, 0), []byte("from-2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client2.Write(packet); err != nil {
		t.Fatal(err)
	}
	e.waitFrame(2 * time.Second)
	validateUDPPath(t, client2, e.info.ID, false, nil, nil, 6)

	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(1, 7), 77, []byte("to-new")); err != nil {
		t.Fatal(err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, protocol.MaxPacketSize)
	n, err := client2.Read(buf)
	if err != nil {
		t.Fatalf("new remote did not receive Send: %v", err)
	}
	if _, _, frame, ok := protocol.DecodeS2CPacket(buf[:n], false, nil); !ok || frame.Control || frame.SpeakerID != 77 || !bytes.Equal(frame.Payload, []byte("to-new")) {
		t.Fatalf("new remote s2c = %+v", frame)
	}

	// Late in-window packet from old address must NOT roll back remote.
	e.sendMedia(4, 1, 0, []byte("late"))
	e.waitFrame(2 * time.Second)

	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(1, 8), 77, []byte("still-new")); err != nil {
		t.Fatal(err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client2.Read(buf)
	if err != nil {
		t.Fatalf("new remote did not receive Send: %v", err)
	}
	if _, _, frame, ok := protocol.DecodeS2CPacket(buf[:n], false, nil); !ok || frame.Control || frame.SpeakerID != 77 || !bytes.Equal(frame.Payload, []byte("still-new")) {
		t.Fatalf("new remote s2c = %+v", frame)
	}

	_ = e.client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := e.client.Read(buf); err == nil {
		t.Fatal("old remote received a Send after migration")
	}
}

func TestUDPRateLimitDropsBurstOverflow(t *testing.T) {
	e := newUDPEnv(t, false)
	for i := range protocol.SessionBurst + 1 {
		e.sendMedia(uint64(i+1), 1, 0, []byte("x"))
	}

	deadline := time.Now().Add(3 * time.Second)
	count := 0
	for count < protocol.SessionBurst {
		select {
		case <-e.frames:
			count++
		case <-time.After(time.Until(deadline)):
			t.Fatalf("frames = %d, want %d", count, protocol.SessionBurst)
		}
	}
	e.expectNoFrame(200 * time.Millisecond)
}

func TestUDPReplayDoesNotConsumeSessionBudget(t *testing.T) {
	e := newUDPEnv(t, false)
	e.sendMedia(1, testMicChannelType, 0, []byte("first"))
	e.waitFrame(2 * time.Second)
	for range protocol.SessionBurst + 10 {
		e.sendMedia(1, testMicChannelType, 0, []byte("replay"))
	}
	e.sendMedia(2, testMicChannelType, 0, []byte("second"))
	if frame := e.waitFrame(2 * time.Second); frame.TransportSeq != 2 {
		t.Fatalf("frame after replay flood = %+v", frame)
	}
}

func TestUDPEncryptedReplayDoesNotConsumeSessionBudget(t *testing.T) {
	e := newUDPEnv(t, true)
	e.sendMedia(1, testMicChannelType, 0, []byte("first"))
	e.waitFrame(2 * time.Second)
	for range protocol.SessionBurst + 10 {
		e.sendMedia(1, testMicChannelType, 0, []byte("replay"))
	}
	e.sendMedia(2, testMicChannelType, 0, []byte("second"))
	if frame := e.waitFrame(2 * time.Second); frame.TransportSeq != 2 {
		t.Fatalf("encrypted frame after replay flood = %+v", frame)
	}
}

func TestUDPRateLimitedPacketDoesNotAdvanceReplayWindow(t *testing.T) {
	e := newUDPEnv(t, false)
	for seq := uint64(1); seq <= protocol.SessionBurst; seq++ {
		e.sendMedia(seq, testMicChannelType, 0, []byte("accepted"))
	}
	for range protocol.SessionBurst {
		e.waitFrame(2 * time.Second)
	}
	const limitedSeq = protocol.SessionBurst + 1
	e.sendMedia(limitedSeq, testMicChannelType, 0, []byte("limited"))
	e.expectNoFrame(150 * time.Millisecond)
	e.clock.Advance(time.Second)
	e.sendMedia(limitedSeq, testMicChannelType, 0, []byte("retry"))
	if frame := e.waitFrame(2 * time.Second); frame.TransportSeq != limitedSeq {
		t.Fatalf("rate-limited sequence was marked replayed: %+v", frame)
	}
}

func TestUDPForgedCiphertextDoesNotLearnRemote(t *testing.T) {
	e := newUDPEnv(t, true)
	packet, err := protocol.EncodeC2SMediaPacket(e.info.ID, 1, true, e.c2s, defaultTestMediaHeader(testMicChannelType, 0), []byte("forged"))
	if err != nil {
		t.Fatal(err)
	}
	packet[protocol.HeaderSize] ^= 1
	for range 16 {
		if _, err := e.client.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	e.expectNoFrame(150 * time.Millisecond)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 0), 7, []byte("x")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("forged ciphertext learned a remote peer: %v", err)
	}
	e.sendMedia(1, testMicChannelType, 0, []byte("valid"))
	if frame := e.waitFrame(2 * time.Second); frame.TransportSeq != 1 {
		t.Fatalf("valid packet after forged ciphertext = %+v", frame)
	}
}

func TestUDPPlaintextForgedFreshSequenceAcceptedBoundary(t *testing.T) {
	e := newUDPEnv(t, false)
	attacker, err := net.DialUDP("udp4", nil, e.pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	forged, err := protocol.EncodeC2SMediaPacket(e.info.ID, 1, false, nil, defaultTestMediaHeader(testMicChannelType, 9), []byte("forged"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attacker.Write(forged); err != nil {
		t.Fatal(err)
	}
	frame := e.waitFrame(2 * time.Second)
	if frame.TransportSeq != 1 || frame.Media.ChannelSeq != 9 || !bytes.Equal(frame.Payload, []byte("forged")) {
		t.Fatalf("forged plaintext frame = %+v", frame)
	}
	if _, err := attacker.Write(forged); err != nil {
		t.Fatal(err)
	}
	e.expectNoFrame(150 * time.Millisecond)
}

func TestUDPForgedCiphertextCannotExhaustTinySessionBudget(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr, err := protocol.NewManagerWithLimits(clock.Now, protocol.Limits{SessionPacketsPerSec: 1, SessionBurst: 1})
	if err != nil {
		t.Fatal(err)
	}
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	frames := make(chan protocol.InboundFrame, 2)
	srv, err := protocol.NewUDPServer(mgr, registry, func(frame protocol.InboundFrame) { frames <- frame }, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	info, err := activateSession(t, mgr, 42, "encrypted", true)
	if err != nil {
		t.Fatal(err)
	}
	c2s, _, err := protocol.DeriveDirectionKeys(info.ID, info.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := protocol.EncodeC2SMediaPacket(info.ID, 1, true, c2s, defaultTestMediaHeader(testMicChannelType, 0), []byte("valid"))
	if err != nil {
		t.Fatal(err)
	}
	forged := append([]byte(nil), valid...)
	forged[protocol.HeaderSize] ^= 1
	for range 16 {
		if _, err := client.Write(forged); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.Write(valid); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-frames:
		if frame.TransportSeq != 1 || !bytes.Equal(frame.Payload, []byte("valid")) {
			t.Fatalf("frame after forged flood = %+v", frame)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("valid frame was rejected after forged flood")
	}
}

func TestUDPIngressBoundsForgedCiphertextAuthenticationWork(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	var received atomic.Int64
	var authenticationDrops atomic.Int64
	var ingressDrops atomic.Int64
	limits := protocol.IngressLimits{
		GlobalPacketsPerSec: 1,
		GlobalBurst:         1,
		SourcePacketsPerSec: 1,
		SourceBurst:         1,
		SourceEntryLimit:    1,
		SourceEntryTTL:      time.Minute,
	}
	srv, err := protocol.NewUDPServer(mgr, registry, nil, limits, protocol.WithStatsHandler(func(sample protocol.StatsSample) {
		switch sample.Kind {
		case protocol.StatsPacketReceived:
			received.Add(1)
		case protocol.StatsDroppedAuthentication:
			authenticationDrops.Add(1)
		case protocol.StatsDroppedGlobalIngress, protocol.StatsDroppedSourceIngress:
			ingressDrops.Add(1)
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	info, err := activateSession(t, mgr, 42, "encrypted", true)
	if err != nil {
		t.Fatal(err)
	}
	c2s, _, err := protocol.DeriveDirectionKeys(info.ID, info.MasterKey)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := protocol.EncodeC2SMediaPacket(info.ID, 1, true, c2s, defaultTestMediaHeader(testMicChannelType, 0), []byte("forged"))
	if err != nil {
		t.Fatal(err)
	}
	forged[protocol.HeaderSize] ^= 1
	const packets = 16
	for range packets {
		if _, err := client.Write(forged); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for received.Load() < packets && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if received.Load() != packets {
		t.Fatalf("received stats = %d, want %d", received.Load(), packets)
	}
	if authenticationDrops.Load() != 1 {
		t.Fatalf("AEAD authentication attempts = %d, want 1", authenticationDrops.Load())
	}
	if ingressDrops.Load() != packets-1 {
		t.Fatalf("ingress drops = %d, want %d", ingressDrops.Load(), packets-1)
	}
}

func TestUDPSendValidation(t *testing.T) {
	e := newUDPEnv(t, false)
	validHdr := defaultTestMediaHeader(testMicChannelType, 0)
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(0, 0), 1, []byte("x")); !errors.Is(err, protocol.ErrChannelTypeReserved) {
		t.Fatalf("type 0 err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, validHdr, 0, []byte("x")); !errors.Is(err, protocol.ErrInvalidSpeakerID) {
		t.Fatalf("speaker 0 err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, validHdr, -1, []byte("x")); !errors.Is(err, protocol.ErrInvalidSpeakerID) {
		t.Fatalf("negative speaker err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(9, 0), 1, []byte("x")); !errors.Is(err, protocol.ErrChannelNotRegistered) {
		t.Fatalf("unregistered channel err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, protocol.MediaHeader{StreamType: 1, CodecID: 99, PtimeMS: 20}, 1, []byte("x")); !errors.Is(err, protocol.ErrInvalidMediaHeader) {
		t.Fatalf("invalid codec err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 15}, 1, []byte("x")); !errors.Is(err, protocol.ErrInvalidMediaHeader) {
		t.Fatalf("invalid ptime err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 20, MediaFlags: 1}, 1, []byte("x")); !errors.Is(err, protocol.ErrInvalidMediaHeader) {
		t.Fatalf("non-zero media flags err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, validHdr, 1, nil); !errors.Is(err, protocol.ErrEmptyPayload) {
		t.Fatalf("empty payload err = %v", err)
	}
	if err := e.srv.Send([16]byte{9}, validHdr, 1, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("unknown session err = %v", err)
	}
	if err := e.srv.Send(e.info.ID, validHdr, 1, []byte("x")); !errors.Is(err, protocol.ErrNoPeer) {
		t.Fatalf("no peer err = %v", err)
	}

	e.sendPing(1, 10)
	e.waitRemote(2 * time.Second)
	if err := e.srv.Send(e.info.ID, validHdr, 1, make([]byte, protocol.MaxPayloadPlaintext+1)); !errors.Is(err, protocol.ErrPayloadTooLarge) {
		t.Fatalf("oversize err = %v", err)
	}
}

func TestUDPUnknownAndGarbagePacketsAreSilent(t *testing.T) {
	e := newUDPEnv(t, false)
	serverAddr := e.pc.LocalAddr().(*net.UDPAddr)
	noise, err := net.DialUDP("udp4", nil, serverAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer noise.Close()
	if _, err := noise.Write(make([]byte, protocol.MaxPacketSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := noise.Write(make([]byte, protocol.MaxPacketSize+1)); err != nil {
		t.Fatal(err)
	}
	if _, err := noise.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	unknown, err := protocol.EncodeC2SMediaPacket([16]byte{77}, 1, false, nil, defaultTestMediaHeader(1, 0), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noise.Write(unknown); err != nil {
		t.Fatal(err)
	}
	e.expectNoFrame(150 * time.Millisecond)

	e.sendMedia(1, 1, 0, []byte("alive"))
	if f := e.waitFrame(2 * time.Second); !bytes.Equal(f.Payload, []byte("alive")) {
		t.Fatalf("frame after garbage = %+v", f)
	}
}

func TestUDPCloseIsIdempotentAndWaitsForReadLoop(t *testing.T) {
	e := newUDPEnv(t, false)
	e.sendMedia(1, 1, 0, []byte("before-close"))
	e.waitFrame(2 * time.Second)

	if err := e.srv.Close(); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUDPPlaintextMaxPayloadReachesOnFrame(t *testing.T) {
	e := newUDPEnv(t, false)
	payload := bytes.Repeat([]byte{0x5a}, protocol.MaxPayloadPlaintext)
	e.sendMedia(1, 1, 0, payload)
	frame := e.waitFrame(2 * time.Second)
	if len(frame.Payload) != protocol.MaxPayloadPlaintext {
		t.Fatalf("payload len = %d, want %d", len(frame.Payload), protocol.MaxPayloadPlaintext)
	}
}

func TestUDPOnFramePayloadMustBeCopiedForAsyncUse(t *testing.T) {
	copied := make(chan []byte, 1)
	frames := make(chan protocol.InboundFrame, 2)
	e := newUDPEnvWithHandler(t, false, func(f protocol.InboundFrame) {
		frames <- f
		select {
		case copied <- append([]byte(nil), f.Payload...):
		default:
		}
	})
	e.frames = frames

	e.sendMedia(1, 1, 0, []byte("first"))
	var first []byte
	select {
	case first = <-copied:
	case <-time.After(2 * time.Second):
		t.Fatal("first frame was not delivered")
	}
	e.sendMedia(2, 1, 0, []byte("second"))
	e.waitFrame(2 * time.Second)
	if !bytes.Equal(first, []byte("first")) {
		t.Fatalf("async payload changed after buffer reuse: %q", first)
	}
}

func TestPurgeLoopRunsOnInjectedTicks(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	if _, err := activateSession(t, mgr, 1, "", false); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(mgr, protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	ticks := make(chan time.Time, 1)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.PurgeLoop(protocol.PurgeInterval, ticks, stop)
	}()

	clock.Advance(protocol.SessionTTL + time.Second)
	ticks <- clock.Now()
	deadline := time.Now().Add(2 * time.Second)
	for mgr.Len() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("purge loop did not remove the expired session")
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("purge loop did not stop")
	}
}

func TestRunPurgeStopsWithContext(t *testing.T) {
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.RunPurge(ctx, time.Millisecond)
	}()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunPurge() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunPurge did not stop after context cancellation")
	}
}

func TestUDPStartThenImmediateCloseReleasesPort(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr)
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}

	probe, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatalf("UDP port was not released after Close: %v", err)
	}
	_ = probe.Close()
}

func TestUDPStartSynchronouslySealsRegistry(t *testing.T) {
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), registry, nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	// Size the loopback receive buffer above the 600-packet burst test so
	// parallel -race runs do not lose datagrams in the kernel queue.
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if err := registry.Register(testDesktopAudioChannelType, protocol.Capabilities{Name: "desktop"}); err == nil {
		t.Fatal("registry accepted a registration after Start returned")
	}
}

func TestUDPStartAfterCloseReleasesRejectedConn(t *testing.T) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().(*net.UDPAddr)
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(pc); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Start after Close error = %v, want net.ErrClosed", err)
	}

	probe, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatalf("rejected conn was not closed: %v", err)
	}
	_ = probe.Close()
}

func TestUDPStartRejectsSecondConnAndClosesIt(t *testing.T) {
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	first, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(first); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	second, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Start(second); err == nil {
		t.Fatal("second Start unexpectedly succeeded")
	}
	if _, err := second.WriteTo([]byte("x"), first.LocalAddr()); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("rejected second conn remained open: %v", err)
	}
}

func TestUDPReadFailureClosesConnAndPreventsRestart(t *testing.T) {
	readErr := errors.New("read failed")
	srv, err := protocol.NewUDPServer(protocol.NewManager(time.Now), protocol.NewChannelTypeRegistry(), nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	first := &failingPacketConn{err: readErr}
	errCh, err := srv.Start(first)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; !errors.Is(err, readErr) {
		t.Fatalf("read-loop error = %v, want %v", err, readErr)
	}
	if first.CloseCount() != 1 {
		t.Fatalf("first conn close count = %d, want 1", first.CloseCount())
	}
	second := &failingPacketConn{err: readErr}
	if _, err := srv.Start(second); err == nil {
		t.Fatal("Start after read failure unexpectedly succeeded")
	}
	if second.CloseCount() != 1 {
		t.Fatalf("rejected conn close count = %d, want 1", second.CloseCount())
	}
}

func TestUDPStatsHandlerReceivesLifecycleSamples(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}

	frames := make(chan protocol.InboundFrame, 16)
	stats := make(chan protocol.StatsSample, 128)
	srv, err := protocol.NewUDPServer(mgr, registry, func(f protocol.InboundFrame) {
		frames <- f
	}, protocol.DefaultIngressLimits(), protocol.WithStatsHandler(func(s protocol.StatsSample) {
		stats <- s
	}))
	if err != nil {
		t.Fatal(err)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	// Size the loopback receive buffer above the 600-packet burst test so
	// parallel -race runs do not lose datagrams in the kernel queue.
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	client, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	info, err := activateSession(t, mgr, 42, "dev-stats", false)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := protocol.EncodeC2SMediaPacket(info.ID, 1, false, nil, defaultTestMediaHeader(testMicChannelType, 0), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(packet); err != nil {
		t.Fatal(err)
	}
	waitForStatsKind(t, stats, protocol.StatsFrameDelivered)
	if _, err := client.Write([]byte("garbage")); err != nil {
		t.Fatal(err)
	}
	waitForStatsKind(t, stats, protocol.StatsDroppedMalformed)

	select {
	case <-frames:
	default:
		t.Fatal("valid frame did not reach onFrame")
	}
}

func waitForStatsKind(t *testing.T, stats <-chan protocol.StatsSample, want protocol.StatsKind) protocol.StatsSample {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case s := <-stats:
			if s.Kind == want {
				return s
			}
		case <-deadline:
			t.Fatalf("timed out waiting for stats kind %d", want)
		}
	}
}

func TestUDPServerHonorsCustomManagerLimits(t *testing.T) {
	mgr, err := protocol.NewManagerWithLimits(time.Now, protocol.Limits{SessionPacketsPerSec: 1, SessionBurst: 1})
	if err != nil {
		t.Fatal(err)
	}
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	frames := make(chan protocol.InboundFrame, 16)
	srv, err := protocol.NewUDPServer(mgr, registry, func(f protocol.InboundFrame) { frames <- f }, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}

	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	// Size the loopback receive buffer above the 600-packet burst test so
	// parallel -race runs do not lose datagrams in the kernel queue.
	_ = pc.SetReadBuffer(1 << 20)
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	client, err := net.DialUDP("udp4", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	info, err := activateSession(t, mgr, 42, "dev-limit", false)
	if err != nil {
		t.Fatal(err)
	}
	send := func(seq uint64) {
		t.Helper()
		packet, err := protocol.EncodeC2SMediaPacket(info.ID, seq, false, nil, defaultTestMediaHeader(testMicChannelType, 0), []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	send(1)
	select {
	case <-frames:
	case <-time.After(2 * time.Second):
		t.Fatal("first frame did not arrive")
	}
	send(2)
	select {
	case f := <-frames:
		t.Fatalf("custom burst=1 allowed second frame: %+v", f)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestUDPReplacementWaitsForSendAndDeactivatesOldSession(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	frames := make(chan protocol.InboundFrame, 2)
	srv, err := protocol.NewUDPServer(mgr, registry, func(frame protocol.InboundFrame) { frames <- frame }, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRevocationHandler(srv.HandleRevocation)
	underlying, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := &blockingPacketConn{PacketConn: underlying, started: make(chan struct{}), release: make(chan struct{})}
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	old, err := activateSession(t, mgr, 42, "old", false)
	if err != nil {
		t.Fatal(err)
	}
	pingBuf := make([]byte, protocol.PingPayloadSize)
	heartbeat, err := protocol.EncodeControlPacket(old.ID, 1, false, nil, protocol.ControlOpPing, pingBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(heartbeat); err != nil {
		t.Fatal(err)
	}
	validateUDPPath(t, client, old.ID, false, nil, nil, 2)
	baseline := len(pc.Writes())
	pc.BlockNextWrite()
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.Send(old.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("audio"))
	}()
	<-pc.started

	replaceDone := make(chan error, 1)
	go func() {
		_, err := activateSession(t, mgr, 42, "new", false)
		replaceDone <- err
	}()
	select {
	case err := <-replaceDone:
		t.Fatalf("activation returned while Send was blocked: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(pc.release)
	if err := <-sendDone; err != nil {
		t.Fatalf("blocked Send = %v", err)
	}
	if err := <-replaceDone; err != nil {
		t.Fatalf("replacement activation = %v", err)
	}

	writes := pc.Writes()[baseline:]
	if len(writes) != 2 {
		t.Fatalf("writes after replacement = %d, want audio then revocation", len(writes))
	}
	_, audioSeq, audioFrame, ok := protocol.DecodeS2CPacket(writes[0], false, nil)
	if !ok || audioFrame.Control || audioFrame.Media.StreamType != testMicChannelType {
		t.Fatalf("first post-replacement write is not audio: ok=%v frame=%+v", ok, audioFrame)
	}
	_, revokeSeq, revokeFrame, ok := protocol.DecodeS2CPacket(writes[1], false, nil)
	if !ok || !revokeFrame.Control || revokeFrame.ControlOp != protocol.ControlOpRevocation || len(revokeFrame.Payload) != 1 || revokeFrame.Payload[0] != byte(protocol.RevocationReplaced) {
		t.Fatalf("second post-replacement write is not revocation: ok=%v frame=%+v", ok, revokeFrame)
	}
	if revokeSeq <= audioSeq {
		t.Fatalf("revocation sequence %d must follow audio sequence %d", revokeSeq, audioSeq)
	}
	if err := srv.Send(old.ID, defaultTestMediaHeader(testMicChannelType, 2), 7, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send on replaced session = %v, want ErrSessionNotFound", err)
	}
	oldFrame, err := protocol.EncodeC2SMediaPacket(old.ID, 3, false, nil, defaultTestMediaHeader(testMicChannelType, 0), []byte("stale"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(oldFrame); err != nil {
		t.Fatal(err)
	}
	select {
	case frame := <-frames:
		t.Fatalf("replaced session delivered frame: %+v", frame)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestUDPExpiredInvalidateWaitsForSendWithoutRevocationHandler(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(mgr, registry, nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	underlying, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := &blockingPacketConn{PacketConn: underlying, started: make(chan struct{}), release: make(chan struct{})}
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	info, err := activateSession(t, mgr, 42, "old", false)
	if err != nil {
		t.Fatal(err)
	}
	pingBuf := make([]byte, protocol.PingPayloadSize)
	heartbeat, err := protocol.EncodeControlPacket(info.ID, 1, false, nil, protocol.ControlOpPing, pingBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(heartbeat); err != nil {
		t.Fatal(err)
	}
	validateUDPPath(t, client, info.ID, false, nil, nil, 2)
	pc.BlockNextWrite()
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.Send(info.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("audio"))
	}()
	<-pc.started
	clock.Advance(protocol.SessionTTL)

	invalidateDone := make(chan int, 1)
	go func() { invalidateDone <- mgr.InvalidateUser(42, protocol.RevocationAuthRevoked) }()
	select {
	case n := <-invalidateDone:
		t.Fatalf("InvalidateUser returned before blocked Send drained: %d", n)
	case <-time.After(50 * time.Millisecond):
	}
	close(pc.release)
	if err := <-sendDone; err != nil {
		t.Fatalf("blocked Send = %v", err)
	}
	if n := <-invalidateDone; n != 1 {
		t.Fatalf("InvalidateUser = %d, want 1", n)
	}
	if err := srv.Send(info.ID, defaultTestMediaHeader(testMicChannelType, 2), 7, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send after invalidation = %v, want ErrSessionNotFound", err)
	}
}

func TestUDPActiveInvalidateWritesRevocationAfterAudio(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(mgr, registry, nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRevocationHandler(srv.HandleRevocation)
	underlying, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := &blockingPacketConn{PacketConn: underlying, started: make(chan struct{}), release: make(chan struct{})}
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	info, err := activateSession(t, mgr, 42, "active", false)
	if err != nil {
		t.Fatal(err)
	}
	pingBuf := make([]byte, protocol.PingPayloadSize)
	heartbeat, err := protocol.EncodeControlPacket(info.ID, 1, false, nil, protocol.ControlOpPing, pingBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(heartbeat); err != nil {
		t.Fatal(err)
	}
	validateUDPPath(t, client, info.ID, false, nil, nil, 2)
	baseline := len(pc.Writes())
	pc.BlockNextWrite()
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.Send(info.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("audio"))
	}()
	<-pc.started
	invalidateDone := make(chan int, 1)
	go func() { invalidateDone <- mgr.InvalidateUser(42, protocol.RevocationAuthRevoked) }()
	select {
	case n := <-invalidateDone:
		t.Fatalf("active InvalidateUser returned early: %d", n)
	case <-time.After(50 * time.Millisecond):
	}
	close(pc.release)
	if err := <-sendDone; err != nil {
		t.Fatalf("blocked Send = %v", err)
	}
	if n := <-invalidateDone; n != 1 {
		t.Fatalf("InvalidateUser = %d, want 1", n)
	}
	writes := pc.Writes()[baseline:]
	if len(writes) != 2 {
		t.Fatalf("writes after active invalidation = %d, want audio+revocation", len(writes))
	}
	_, audioSeq, audioFrame, ok := protocol.DecodeS2CPacket(writes[0], false, nil)
	if !ok || audioFrame.Control || audioFrame.Media.StreamType != testMicChannelType {
		t.Fatalf("first invalidation write = %+v", audioFrame)
	}
	_, revokeSeq, revokeFrame, ok := protocol.DecodeS2CPacket(writes[1], false, nil)
	if !ok || !revokeFrame.Control || revokeFrame.ControlOp != protocol.ControlOpRevocation || len(revokeFrame.Payload) != 1 || revokeFrame.Payload[0] != byte(protocol.RevocationAuthRevoked) {
		t.Fatalf("second invalidation write = %+v", revokeFrame)
	}
	if revokeSeq <= audioSeq {
		t.Fatalf("revocation sequence %d did not follow audio %d", revokeSeq, audioSeq)
	}
	if err := srv.Send(info.ID, defaultTestMediaHeader(testMicChannelType, 2), 7, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
		t.Fatalf("Send after active invalidation = %v, want ErrSessionNotFound", err)
	}
}

func TestUDPTeardownAfterGetSessionDropsInFlightFrame(t *testing.T) {
	tests := []struct {
		name     string
		teardown func(*udpEnv)
	}{
		{
			name: "invalidate",
			teardown: func(e *udpEnv) {
				if n := e.mgr.InvalidateUser(42, protocol.RevocationAuthRevoked); n != 1 {
					e.t.Fatalf("InvalidateUser = %d, want 1", n)
				}
			},
		},
		{
			name: "purge",
			teardown: func(e *udpEnv) {
				e.clock.Advance(protocol.SessionTTL)
				if n := e.mgr.Purge(); n != 1 {
					e.t.Fatalf("Purge = %d, want 1", n)
				}
			},
		},
		{
			name: "activate_prepared",
			teardown: func(e *udpEnv) {
				prepared, err := e.mgr.Prepare(42, "replacement", false)
				if err != nil {
					e.t.Fatal(err)
				}
				info, err := e.mgr.ActivatePrepared(prepared, &e.info.ID)
				if err != nil {
					e.t.Fatal(err)
				}
				if !info.ReplacedPrevious {
					e.t.Fatal("ActivatePrepared did not replace the parked session")
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			frames := make(chan protocol.InboundFrame, 1)
			paused := make(chan struct{})
			release := make(chan struct{})
			var pausedOnce sync.Once
			var releaseOnce sync.Once
			releaseGate := func() { releaseOnce.Do(func() { close(release) }) }
			defer releaseGate()
			e := newUDPEnvWithHandler(t, false, func(frame protocol.InboundFrame) {
				frames <- frame
			}, protocol.WithReceiveGate(func() {
				pausedOnce.Do(func() { close(paused) })
				<-release
			}))
			e.frames = frames

			e.sendMedia(1, testMicChannelType, 0, []byte("in-flight"))
			select {
			case <-paused:
			case <-time.After(2 * time.Second):
				t.Fatal("receive did not pause after getSession")
			}
			tc.teardown(e)
			releaseGate()
			e.expectNoFrame(100 * time.Millisecond)
			if err := e.srv.Send(e.info.ID, defaultTestMediaHeader(testMicChannelType, 0), 7, []byte("x")); !errors.Is(err, protocol.ErrSessionNotFound) {
				t.Fatalf("Send after %s = %v, want ErrSessionNotFound", tc.name, err)
			}
		})
	}
}

func TestUDPExpiredReplacementWaitsForSendWithoutNotification(t *testing.T) {
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	mgr := protocol.NewManager(clock.Now)
	registry := protocol.NewChannelTypeRegistry()
	if err := registry.Register(testMicChannelType, protocol.Capabilities{Name: "mic"}); err != nil {
		t.Fatal(err)
	}
	srv, err := protocol.NewUDPServer(mgr, registry, nil, protocol.DefaultIngressLimits())
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetRevocationHandler(srv.HandleRevocation)
	underlying, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	pc := &blockingPacketConn{PacketConn: underlying, started: make(chan struct{}), release: make(chan struct{})}
	if _, err := srv.Start(pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	client, err := net.DialUDP("udp4", nil, underlying.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	old, err := activateSession(t, mgr, 42, "old", false)
	if err != nil {
		t.Fatal(err)
	}
	pingBuf := make([]byte, protocol.PingPayloadSize)
	heartbeat, err := protocol.EncodeControlPacket(old.ID, 1, false, nil, protocol.ControlOpPing, pingBuf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(heartbeat); err != nil {
		t.Fatal(err)
	}
	validateUDPPath(t, client, old.ID, false, nil, nil, 2)
	baseline := len(pc.Writes())
	pc.BlockNextWrite()
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- srv.Send(old.ID, defaultTestMediaHeader(testMicChannelType, 1), 7, []byte("audio"))
	}()
	<-pc.started
	clock.Advance(protocol.SessionTTL)
	prepared, err := mgr.Prepare(42, "new", false)
	if err != nil {
		t.Fatal(err)
	}
	replaceDone := make(chan error, 1)
	go func() {
		_, err := mgr.ActivatePrepared(prepared, nil)
		replaceDone <- err
	}()
	select {
	case err := <-replaceDone:
		t.Fatalf("expired replacement returned before blocked Send drained: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(pc.release)
	if err := <-sendDone; err != nil {
		t.Fatalf("blocked Send = %v", err)
	}
	if err := <-replaceDone; err != nil {
		t.Fatalf("expired replacement = %v", err)
	}
	writes := pc.Writes()[baseline:]
	if len(writes) != 1 {
		t.Fatalf("writes after expired replacement = %d, want only audio", len(writes))
	}
	if _, _, frame, ok := protocol.DecodeS2CPacket(writes[0], false, nil); !ok || frame.Control || frame.Media.StreamType != testMicChannelType {
		t.Fatalf("expired replacement write = %x", writes[0])
	}
}
