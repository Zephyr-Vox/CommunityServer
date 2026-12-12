package protocol_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"zephyr.vox/server/ce/internal/protocol"
)

func TestPacketConstants(t *testing.T) {
	if protocol.MaxPayloadEncrypted != 1142 {
		t.Fatalf("MaxPayloadEncrypted = %d, want 1142", protocol.MaxPayloadEncrypted)
	}
	if protocol.MaxPayloadPlaintext != 1158 {
		t.Fatalf("MaxPayloadPlaintext = %d, want 1158", protocol.MaxPayloadPlaintext)
	}
	if protocol.MaxPayload(true) != protocol.MaxPayloadEncrypted || protocol.MaxPayload(false) != protocol.MaxPayloadPlaintext {
		t.Fatal("MaxPayload must match the fixed constants")
	}
	if protocol.MinPacketSize(true) != 48 || protocol.MinPacketSize(false) != 32 {
		t.Fatalf("MinPacketSize = (%d, %d), want (48, 32)", protocol.MinPacketSize(true), protocol.MinPacketSize(false))
	}
}

func TestEncodeDecodeCompactFramesRoundTrip(t *testing.T) {
	wantID := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	payload := []byte("opus audio")

	// c2s media uses compact 4-byte header (saves 8 bytes over s2c).
	c2sPkt, err := protocol.EncodeC2SMediaPacket(wantID, 7, false, nil, 2, 0x4242, 0, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(c2sPkt) != protocol.HeaderSize+protocol.C2SMediaHeaderSize+len(payload) {
		t.Fatalf("c2s packet len = %d, want %d", len(c2sPkt), protocol.HeaderSize+protocol.C2SMediaHeaderSize+len(payload))
	}
	gotID, seq, c2sFrame, ok := protocol.DecodeC2SPacket(c2sPkt, false, nil)
	if !ok || gotID != wantID || seq != 7 || c2sFrame.Control || c2sFrame.StreamType != 2 || c2sFrame.ChannelSeq != 0x4242 || !bytes.Equal(c2sFrame.Payload, payload) {
		t.Fatalf("c2s decode = (%x, %d, %+v, ok=%v)", gotID, seq, c2sFrame, ok)
	}

	// s2c media carries 12-byte header with speaker_id.
	s2cPkt, err := protocol.EncodeS2CMediaPacket(wantID, 9, false, nil, 2, 0x4242, 0, 42, payload)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2cPkt) != protocol.HeaderSize+protocol.S2CMediaHeaderSize+len(payload) {
		t.Fatalf("s2c packet len = %d", len(s2cPkt))
	}
	gotID, seq, s2cFrame, ok := protocol.DecodeS2CPacket(s2cPkt, false, nil)
	if !ok || gotID != wantID || seq != 9 || s2cFrame.Control || s2cFrame.StreamType != 2 || s2cFrame.ChannelSeq != 0x4242 || s2cFrame.SpeakerID != 42 || !bytes.Equal(s2cFrame.Payload, payload) {
		t.Fatalf("s2c decode = (%x, %d, %+v, ok=%v)", gotID, seq, s2cFrame, ok)
	}

	// Control frames use compact 2-byte header (0x00 | control_op).
	ts := make([]byte, protocol.PingPayloadSize)
	binary.BigEndian.PutUint64(ts, 123456789)
	ctrlPkt, err := protocol.EncodeControlPacket(wantID, 11, false, nil, protocol.ControlOpPing, ts)
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrlPkt) != protocol.HeaderSize+protocol.ControlHeaderSize+protocol.PingPayloadSize {
		t.Fatalf("control packet len = %d", len(ctrlPkt))
	}
	gotID, seq, ctrlFrame, ok := protocol.DecodeC2SPacket(ctrlPkt, false, nil)
	if !ok || gotID != wantID || seq != 11 || !ctrlFrame.Control || ctrlFrame.ControlOp != protocol.ControlOpPing || !bytes.Equal(ctrlFrame.Payload, ts) {
		t.Fatalf("control decode = (%x, %d, %+v, ok=%v)", gotID, seq, ctrlFrame, ok)
	}
}

func TestDecodePacketRejectsMalformedPackets(t *testing.T) {
	id := [16]byte{1}
	packet, err := protocol.EncodeS2CMediaPacket(id, 1, false, nil, 1, 0, 0, 99, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"truncated header", func(b []byte) []byte { return b[:protocol.HeaderSize-1] }},
		{"magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"version", func(b []byte) []byte { b[4] = 2; return b }},
		{"outer flags", func(b []byte) []byte { b[5] = 1; return b }},
		{"truncated s2c media", func(b []byte) []byte { return b[:protocol.HeaderSize+protocol.S2CMediaHeaderSize-1] }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, _, ok := protocol.DecodeS2CPacket(tt.mutate(append([]byte(nil), packet...)), false, nil); ok {
				t.Fatal("invalid packet accepted")
			}
		})
	}

	oversize := make([]byte, protocol.MaxPacketSize+1)
	copy(oversize, packet)
	if _, _, _, ok := protocol.DecodeS2CPacket(oversize, false, nil); ok {
		t.Fatal("oversize datagram accepted")
	}
}

func TestDecodePacketRejectsSequenceZero(t *testing.T) {
	raw := make([]byte, protocol.HeaderSize+protocol.ControlHeaderSize)
	copy(raw[:4], protocol.Magic)
	raw[4] = protocol.ProtocolVersion
	if _, seq, _, ok := protocol.DecodeS2CPacket(raw, false, nil); ok {
		t.Fatalf("plaintext seq=%d packet accepted, want rejection", seq)
	}
}

func TestEncodePacketRejectsSequenceZeroAndOversize(t *testing.T) {
	if _, err := protocol.EncodeC2SMediaPacket([16]byte{1}, 0, false, nil, 1, 0, 0, []byte("x")); err != protocol.ErrSequenceZero {
		t.Fatalf("err = %v, want ErrSequenceZero", err)
	}
	big := make([]byte, protocol.MaxPayloadPlaintext+1)
	if _, err := protocol.EncodeC2SMediaPacket([16]byte{1}, 1, false, nil, 1, 0, 0, big); err != protocol.ErrPayloadTooLarge {
		t.Fatalf("err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestChannelSpeakerIDUsesBigEndian(t *testing.T) {
	want := int64(0x0102030405060708)
	packet, err := protocol.EncodeS2CMediaPacket([16]byte{1}, 1, false, nil, 1, 0, 0, want, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	body := packet[protocol.HeaderSize:]
	if got := int64(binary.BigEndian.Uint64(body[4:12])); got != want {
		t.Fatalf("speaker bytes = %x, want big endian %x", uint64(got), uint64(want))
	}
}
