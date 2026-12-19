package protocol_test

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/protocol"
)

func TestPacketConstants(t *testing.T) {
	if protocol.Magic != "ZVX2" {
		t.Fatalf("Magic = %q, want %q", protocol.Magic, "ZVX2")
	}
	if protocol.ProtocolVersion != 2 {
		t.Fatalf("ProtocolVersion = %d, want 2", protocol.ProtocolVersion)
	}
	if protocol.HeaderSize != 30 || protocol.ControlHeaderSize != 2 || protocol.C2SMediaHeaderSize != 8 || protocol.S2CMediaHeaderSize != 16 || protocol.ChannelHeaderSize != 16 || protocol.TagSize != 16 || protocol.MaxPacketSize != 1200 {
		t.Fatalf("unexpected header/size constants: header=%d ctrl=%d c2s=%d s2c=%d chan=%d tag=%d max=%d",
			protocol.HeaderSize, protocol.ControlHeaderSize, protocol.C2SMediaHeaderSize, protocol.S2CMediaHeaderSize, protocol.ChannelHeaderSize, protocol.TagSize, protocol.MaxPacketSize)
	}
	if protocol.MaxPayloadEncrypted != 1138 {
		t.Fatalf("MaxPayloadEncrypted = %d, want 1138", protocol.MaxPayloadEncrypted)
	}
	if protocol.MaxPayloadPlaintext != 1154 {
		t.Fatalf("MaxPayloadPlaintext = %d, want 1154", protocol.MaxPayloadPlaintext)
	}
	if protocol.MaxPayload(true) != protocol.MaxPayloadEncrypted || protocol.MaxPayload(false) != protocol.MaxPayloadPlaintext {
		t.Fatal("MaxPayload must match the fixed constants")
	}
	if protocol.MinPacketSize(true) != 48 || protocol.MinPacketSize(false) != 32 {
		t.Fatalf("MinPacketSize = (%d, %d), want (48, 32)", protocol.MinPacketSize(true), protocol.MinPacketSize(false))
	}
	if protocol.PathTokenSize != 16 || protocol.PathChallengePayloadSize != 17 || protocol.PingPayloadSize != 8 {
		t.Fatalf("control payload constants = (%d, %d, %d), want (16, 17, 8)", protocol.PathTokenSize, protocol.PathChallengePayloadSize, protocol.PingPayloadSize)
	}
	if protocol.PathPurposeValidate != 0 || protocol.PathPurposeRTTProbe != 1 {
		t.Fatalf("PathChallengePurpose = (%d, %d), want (0, 1)", protocol.PathPurposeValidate, protocol.PathPurposeRTTProbe)
	}
	if protocol.SessionTTL != 90*time.Second || protocol.LivenessTimeout != 20*time.Second || protocol.PurgeInterval != 5*time.Second {
		t.Fatalf("session timers = (ttl=%v, liveness=%v, purge=%v), want (90s, 20s, 5s)", protocol.SessionTTL, protocol.LivenessTimeout, protocol.PurgeInterval)
	}
}

func TestMediaHeaderValidators(t *testing.T) {
	if !protocol.ValidCodecID(protocol.CodecIDOpus) {
		t.Fatal("CodecIDOpus rejected")
	}
	for _, bad := range []uint8{0, 2, 255} {
		if protocol.ValidCodecID(bad) {
			t.Fatalf("unexpected valid codec id %d", bad)
		}
	}
	for _, good := range []uint8{10, 20, 40, 60} {
		if !protocol.ValidPtimeMS(good) {
			t.Fatalf("valid ptime_ms %d rejected", good)
		}
	}
	for _, bad := range []uint8{0, 5, 15, 30, 80, 120, 255} {
		if protocol.ValidPtimeMS(bad) {
			t.Fatalf("invalid ptime_ms %d accepted", bad)
		}
	}
}

// TestEncodeDecodeZVX2MediaHeader8BAnd16BRoundTrip verifies the exact ZVX2
// 8-byte C2S media header and 16-byte S2C media header wire layout and round-trip
// decoding across both plaintext and AES-256-GCM encrypted modes.
func TestEncodeDecodeZVX2MediaHeader8BAnd16BRoundTrip(t *testing.T) {
	wantID := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	payload := []byte("opus audio payload")

	headers := []protocol.MediaHeader{
		{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 10, MediaFlags: 0, StreamEpoch: 0x0001, ChannelSeq: 0x0002},
		{StreamType: 2, CodecID: protocol.CodecIDOpus, PtimeMS: 20, MediaFlags: 0, StreamEpoch: 0x1234, ChannelSeq: 0x4242},
		{StreamType: 2, CodecID: protocol.CodecIDOpus, PtimeMS: 40, MediaFlags: 0, StreamEpoch: 0xabcd, ChannelSeq: 0xffff},
		{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 60, MediaFlags: 0x05, StreamEpoch: 0xffff, ChannelSeq: 0x0000},
	}

	for _, encrypted := range []bool{false, true} {
		mode := "plaintext"
		var useKey []byte
		tagOverhead := 0
		if encrypted {
			mode = "encrypted"
			useKey = key
			tagOverhead = protocol.TagSize
		}
		t.Run(mode, func(t *testing.T) {
			for i, hdr := range headers {
				seq := uint64(i + 1)
				// 8-byte C2S media header round-trip.
				c2sPkt, err := protocol.EncodeC2SMediaPacket(wantID, seq, encrypted, useKey, hdr, payload)
				if err != nil {
					t.Fatalf("EncodeC2SMediaPacket[%d]: %v", i, err)
				}
				wantC2SLen := protocol.HeaderSize + protocol.C2SMediaHeaderSize + len(payload) + tagOverhead
				if len(c2sPkt) != wantC2SLen {
					t.Fatalf("c2s packet len = %d, want %d", len(c2sPkt), wantC2SLen)
				}
				if string(c2sPkt[0:4]) != "ZVX2" || c2sPkt[4] != 2 || c2sPkt[5] != 0 {
					t.Fatalf("outer header prefix = %x", c2sPkt[:6])
				}
				if !encrypted {
					body := c2sPkt[protocol.HeaderSize:]
					if body[0] != hdr.StreamType || body[1] != hdr.CodecID || body[2] != hdr.PtimeMS || body[3] != hdr.MediaFlags ||
						binary.BigEndian.Uint16(body[4:6]) != hdr.StreamEpoch || binary.BigEndian.Uint16(body[6:8]) != hdr.ChannelSeq {
						t.Fatalf("raw c2s 8B media header = %x, want %+v", body[:8], hdr)
					}
				}
				gotID, gotSeq, c2sFrame, ok := protocol.DecodeC2SPacket(c2sPkt, encrypted, useKey)
				if !ok || gotID != wantID || gotSeq != seq || c2sFrame.Control || c2sFrame.Media != hdr || !bytes.Equal(c2sFrame.Payload, payload) {
					t.Fatalf("c2s decode = (%x, %d, %+v, ok=%v), want header %+v", gotID, gotSeq, c2sFrame, ok, hdr)
				}

				// 16-byte S2C media header round-trip (8B MediaHeader + 8B SpeakerID).
				speakerID := int64(0x0102030405060700 + i + 1)
				s2cPkt, err := protocol.EncodeS2CMediaPacket(wantID, seq+100, encrypted, useKey, hdr, speakerID, payload)
				if err != nil {
					t.Fatalf("EncodeS2CMediaPacket[%d]: %v", i, err)
				}
				wantS2CLen := protocol.HeaderSize + protocol.S2CMediaHeaderSize + len(payload) + tagOverhead
				if len(s2cPkt) != wantS2CLen {
					t.Fatalf("s2c packet len = %d, want %d", len(s2cPkt), wantS2CLen)
				}
				if !encrypted {
					body := s2cPkt[protocol.HeaderSize:]
					if body[0] != hdr.StreamType || body[1] != hdr.CodecID || body[2] != hdr.PtimeMS || body[3] != hdr.MediaFlags ||
						binary.BigEndian.Uint16(body[4:6]) != hdr.StreamEpoch || binary.BigEndian.Uint16(body[6:8]) != hdr.ChannelSeq ||
						int64(binary.BigEndian.Uint64(body[8:16])) != speakerID {
						t.Fatalf("raw s2c 16B media header = %x, want %+v speaker=%x", body[:16], hdr, speakerID)
					}
				}
				gotID, gotSeq, s2cFrame, ok := protocol.DecodeS2CPacket(s2cPkt, encrypted, useKey)
				if !ok || gotID != wantID || gotSeq != seq+100 || s2cFrame.Control || s2cFrame.Media != hdr || s2cFrame.SpeakerID != speakerID || !bytes.Equal(s2cFrame.Payload, payload) {
					t.Fatalf("s2c decode = (%x, %d, %+v, ok=%v), want header %+v speaker=%d", gotID, gotSeq, s2cFrame, ok, hdr, speakerID)
				}
			}
		})
	}
}

func TestEncodeDecodeControlFramesRoundTrip(t *testing.T) {
	wantID := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

	// PING (8B client_ts_ms).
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

	// PATH_CHALLENGE (16B token + 1B purpose).
	challengePayload := make([]byte, protocol.PathChallengePayloadSize)
	for i := range protocol.PathTokenSize {
		challengePayload[i] = byte(i + 1)
	}
	challengePayload[protocol.PathTokenSize] = byte(protocol.PathPurposeRTTProbe)
	chPkt, err := protocol.EncodeControlPacket(wantID, 12, false, nil, protocol.ControlOpPathChallenge, challengePayload)
	if err != nil {
		t.Fatal(err)
	}
	gotID, seq, s2cCtrl, ok := protocol.DecodeS2CPacket(chPkt, false, nil)
	if !ok || gotID != wantID || seq != 12 || !s2cCtrl.Control || s2cCtrl.ControlOp != protocol.ControlOpPathChallenge || !bytes.Equal(s2cCtrl.Payload, challengePayload) {
		t.Fatalf("path challenge decode = (%x, %d, %+v, ok=%v)", gotID, seq, s2cCtrl, ok)
	}

	// BYE (0B payload).
	byePkt, err := protocol.EncodeControlPacket(wantID, 13, false, nil, protocol.ControlOpBye, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(byePkt) != protocol.MinControlPacketSize(false) {
		t.Fatalf("bye packet len = %d, want %d", len(byePkt), protocol.MinControlPacketSize(false))
	}
	gotID, seq, byeFrame, ok := protocol.DecodeC2SPacket(byePkt, false, nil)
	if !ok || gotID != wantID || seq != 13 || !byeFrame.Control || byeFrame.ControlOp != protocol.ControlOpBye || len(byeFrame.Payload) != 0 {
		t.Fatalf("bye decode = (%x, %d, %+v, ok=%v)", gotID, seq, byeFrame, ok)
	}
}

func TestDecodePacketRejectsMalformedPackets(t *testing.T) {
	id := [16]byte{1}
	hdr := protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 20, StreamEpoch: 1, ChannelSeq: 1}
	s2cPacket, err := protocol.EncodeS2CMediaPacket(id, 1, false, nil, hdr, 99, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	c2sPacket, err := protocol.EncodeC2SMediaPacket(id, 1, false, nil, hdr, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"truncated header", func(b []byte) []byte { return b[:protocol.HeaderSize-1] }},
		{"bad magic", func(b []byte) []byte { b[0] = 'X'; return b }},
		{"legacy magic rejected", func(b []byte) []byte { b[3] = '1'; return b }},
		{"version 1 rejected", func(b []byte) []byte { b[4] = 1; return b }},
		{"version 3 rejected", func(b []byte) []byte { b[4] = 3; return b }},
		{"outer flags", func(b []byte) []byte { b[5] = 1; return b }},
		{"truncated s2c media", func(b []byte) []byte { return b[:protocol.HeaderSize+protocol.S2CMediaHeaderSize-1] }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, _, ok := protocol.DecodeS2CPacket(tt.mutate(append([]byte(nil), s2cPacket...)), false, nil); ok {
				t.Fatal("invalid s2c packet accepted")
			}
		})
	}

	if _, _, _, ok := protocol.DecodeC2SPacket(c2sPacket[:protocol.HeaderSize+protocol.C2SMediaHeaderSize-1], false, nil); ok {
		t.Fatal("truncated c2s media packet accepted")
	}

	oversize := make([]byte, protocol.MaxPacketSize+1)
	copy(oversize, s2cPacket)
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
	hdr := protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 20}
	if _, err := protocol.EncodeC2SMediaPacket([16]byte{1}, 0, false, nil, hdr, []byte("x")); err != protocol.ErrSequenceZero {
		t.Fatalf("err = %v, want ErrSequenceZero", err)
	}
	if _, err := protocol.EncodeS2CMediaPacket([16]byte{1}, 0, false, nil, hdr, 1, []byte("x")); err != protocol.ErrSequenceZero {
		t.Fatalf("s2c err = %v, want ErrSequenceZero", err)
	}
	big := make([]byte, protocol.MaxPayloadPlaintext+1)
	if _, err := protocol.EncodeC2SMediaPacket([16]byte{1}, 1, false, nil, hdr, big); err != protocol.ErrPayloadTooLarge {
		t.Fatalf("err = %v, want ErrPayloadTooLarge", err)
	}
	if _, err := protocol.EncodeS2CMediaPacket([16]byte{1}, 1, false, nil, hdr, 1, big); err != protocol.ErrPayloadTooLarge {
		t.Fatalf("s2c err = %v, want ErrPayloadTooLarge", err)
	}
}

func TestChannelSpeakerIDUsesBigEndian(t *testing.T) {
	want := int64(0x0102030405060708)
	hdr := protocol.MediaHeader{StreamType: 1, CodecID: protocol.CodecIDOpus, PtimeMS: 20, StreamEpoch: 0x090a, ChannelSeq: 0x0b0c}
	packet, err := protocol.EncodeS2CMediaPacket([16]byte{1}, 1, false, nil, hdr, want, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	body := packet[protocol.HeaderSize:]
	if got := int64(binary.BigEndian.Uint64(body[8:16])); got != want {
		t.Fatalf("speaker bytes = %x, want big endian %x", uint64(got), uint64(want))
	}
}
