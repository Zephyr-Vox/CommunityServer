package protocol

import "encoding/binary"

// Packet layout (ZVX1 Protocol v1):
//
// Outer header (30 bytes, plaintext + AES-256-GCM AAD):
//   0..4    magic      = "ZVX1" (4B)
//   4       version    = 1      (1B)
//   5       flags      = 0      (1B, reserved)
//   6..22   session_id = raw 16B
//   22..30  seq        = uint64 BE (>= 1)
//
// Encrypted body (plaintext mode omits AEAD; encrypted mode appends 16B GCM tag):
//   [Control frame] byte[0] == 0 (2B compact header):
//     0     stream_type = 0 (1B)
//     1     control_op  (1B):
//             0x01 PING            (c2s: 8B client_ts_ms uint64 BE)
//             0x02 PONG            (s2c: 8B echoed client_ts_ms uint64 BE)
//             0x03 PATH_CHALLENGE  (s2c: 16B random token)
//             0x04 PATH_RESPONSE   (c2s: 16B echoed token)
//             0x05 REVOCATION      (s2c: 1B RevocationReason)
//             0x06 BYE             (c2s: 0B)
//             0x07 PATH_CONFIRMED  (s2c: 0B)
//     2..n  control_payload
//
//   [c2s media frame] byte[0] in 1..255 (4B compact header):
//     0     stream_type  (1B, registered stream)
//     1..3  channel_seq  (uint16 BE)
//     3     media_flags  (1B, reserved must be 0)
//     4..n  media_payload (1..=MaxPayload bytes)
//
//   [s2c media frame] byte[0] in 1..255 (12B header):
//     0     stream_type  (1B)
//     1..3  channel_seq  (uint16 BE)
//     3     media_flags  (1B, reserved must be 0)
//     4..12 speaker_id   (uint64 BE, positive Snowflake)
//     12..n media_payload (1..=MaxPayload bytes)
const (
	// Magic identifies a ZephyrVox v1 voice datagram.
	Magic = "ZVX1"

	// ProtocolVersion is the fixed outer protocol version carried in every datagram.
	ProtocolVersion = 1

	// HeaderSize is the fixed outer header: magic + version + flags + session id + seq.
	HeaderSize = 30
	// ControlHeaderSize is the 2-byte inner header of type-0 control frames.
	ControlHeaderSize = 2
	// C2SMediaHeaderSize is the 4-byte inner header of c2s media frames.
	C2SMediaHeaderSize = 4
	// S2CMediaHeaderSize is the 12-byte inner header of s2c media frames.
	S2CMediaHeaderSize = 12
	// ChannelHeaderSize is kept as an alias for S2CMediaHeaderSize because s2c
	// framing governs the per-packet payload cap.
	ChannelHeaderSize = S2CMediaHeaderSize
	// TagSize is the AES-GCM authentication tag size.
	TagSize = 16

	// MaxPacketSize is the hard datagram limit staying safely under IPv6's
	// 1280-byte minimum MTU.
	MaxPacketSize = 1200

	// MaxPayloadEncrypted / MaxPayloadPlaintext are bounded by s2c media framing
	// so any valid c2s payload fits in a relayed s2c datagram without fragmentation.
	MaxPayloadEncrypted = MaxPacketSize - HeaderSize - S2CMediaHeaderSize - TagSize // 1142
	MaxPayloadPlaintext = MaxPacketSize - HeaderSize - S2CMediaHeaderSize           // 1158

	// ControlChannelType reserves stream_type 0 for transport control frames.
	ControlChannelType uint8 = 0
	// HeartbeatChannelType is an alias for ControlChannelType.
	HeartbeatChannelType uint8 = ControlChannelType

	// PathTokenSize is the fixed byte length of a PATH_CHALLENGE/PATH_RESPONSE nonce.
	PathTokenSize = 16
	// PingPayloadSize is the fixed 8-byte client timestamp carried by PING/PONG.
	PingPayloadSize = 8
)

// ControlOp identifies one stream_type=0 transport control opcode.
type ControlOp uint8

const (
	ControlOpPing          ControlOp = 0x01
	ControlOpPong          ControlOp = 0x02
	ControlOpPathChallenge ControlOp = 0x03
	ControlOpPathResponse  ControlOp = 0x04
	ControlOpRevocation    ControlOp = 0x05
	ControlOpBye           ControlOp = 0x06
	ControlOpPathConfirmed ControlOp = 0x07
)

// C2SFrame is one decoded client-to-server ZVX1 v1 inner frame.
type C2SFrame struct {
	Control    bool
	ControlOp  ControlOp
	StreamType uint8
	ChannelSeq uint16
	MediaFlags uint8
	Payload    []byte
}

// S2CFrame is one decoded server-to-client ZVX1 v1 inner frame.
type S2CFrame struct {
	Control    bool
	ControlOp  ControlOp
	StreamType uint8
	ChannelSeq uint16
	MediaFlags uint8
	SpeakerID  int64
	Payload    []byte
}

// MaxPayload returns the maximum media payload size for one datagram in the
// given mode. Clients receive this value in voice.join.
func MaxPayload(encrypted bool) int {
	if encrypted {
		return MaxPayloadEncrypted
	}
	return MaxPayloadPlaintext
}

// MinControlPacketSize returns the smallest structurally valid control datagram
// (0-byte control payload such as BYE or PATH_CONFIRMED).
func MinControlPacketSize(encrypted bool) int {
	if encrypted {
		return HeaderSize + ControlHeaderSize + TagSize
	}
	return HeaderSize + ControlHeaderSize
}

// MinPacketSize returns the smallest structurally valid ZVX1 v1 datagram.
func MinPacketSize(encrypted bool) int {
	return MinControlPacketSize(encrypted)
}

// putOuterHeader writes the fixed 30-byte outer header to dst.
func putOuterHeader(dst []byte, sessionID [16]byte, seq uint64) {
	copy(dst[0:4], Magic)
	dst[4] = ProtocolVersion
	dst[5] = 0
	copy(dst[6:22], sessionID[:])
	binary.BigEndian.PutUint64(dst[22:30], seq)
}

// parseOuterHeader validates the outer header and returns the session id and
// sequence. Invalid packets return ok=false for silent drop.
func parseOuterHeader(p []byte) (sessionID [16]byte, seq uint64, ok bool) {
	if len(p) < HeaderSize || len(p) > MaxPacketSize {
		return sessionID, 0, false
	}
	if string(p[0:4]) != Magic || p[4] != ProtocolVersion || p[5] != 0 {
		return sessionID, 0, false
	}
	copy(sessionID[:], p[6:22])
	seq = binary.BigEndian.Uint64(p[22:30])
	if seq == 0 {
		return sessionID, 0, false
	}
	return sessionID, seq, true
}

// parseC2SBody parses a decrypted (or plaintext) c2s inner frame body.
func parseC2SBody(body []byte) (C2SFrame, bool) {
	if len(body) < ControlHeaderSize {
		return C2SFrame{}, false
	}
	if body[0] == ControlChannelType {
		return C2SFrame{
			Control:   true,
			ControlOp: ControlOp(body[1]),
			Payload:   body[ControlHeaderSize:],
		}, true
	}
	if len(body) < C2SMediaHeaderSize {
		return C2SFrame{}, false
	}
	return C2SFrame{
		StreamType: body[0],
		ChannelSeq: binary.BigEndian.Uint16(body[1:3]),
		MediaFlags: body[3],
		Payload:    body[C2SMediaHeaderSize:],
	}, true
}

// parseS2CBody parses a decrypted (or plaintext) s2c inner frame body.
func parseS2CBody(body []byte) (S2CFrame, bool) {
	if len(body) < ControlHeaderSize {
		return S2CFrame{}, false
	}
	if body[0] == ControlChannelType {
		return S2CFrame{
			Control:   true,
			ControlOp: ControlOp(body[1]),
			Payload:   body[ControlHeaderSize:],
		}, true
	}
	if len(body) < S2CMediaHeaderSize {
		return S2CFrame{}, false
	}
	return S2CFrame{
		StreamType: body[0],
		ChannelSeq: binary.BigEndian.Uint16(body[1:3]),
		MediaFlags: body[3],
		SpeakerID:  int64(binary.BigEndian.Uint64(body[4:12])),
		Payload:    body[S2CMediaHeaderSize:],
	}, true
}

// EncodeControlPacket assembles a type-0 control datagram with a 2-byte inner
// control header. Convenience API for tests and clients.
func EncodeControlPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, op ControlOp, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	body := make([]byte, ControlHeaderSize+len(payload))
	body[0] = ControlChannelType
	body[1] = byte(op)
	copy(body[ControlHeaderSize:], payload)
	return sealBodyPacket(sessionID, seq, encrypted, key, body)
}

// EncodeC2SMediaPacket assembles a compact 4-byte-header c2s media datagram.
func EncodeC2SMediaPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, streamType uint8, channelSeq uint16, mediaFlags uint8, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	if len(payload) > MaxPayload(encrypted) {
		return nil, ErrPayloadTooLarge
	}
	body := make([]byte, C2SMediaHeaderSize+len(payload))
	body[0] = streamType
	binary.BigEndian.PutUint16(body[1:3], channelSeq)
	body[3] = mediaFlags
	copy(body[C2SMediaHeaderSize:], payload)
	return sealBodyPacket(sessionID, seq, encrypted, key, body)
}

// EncodeS2CMediaPacket assembles a 12-byte-header s2c media datagram.
func EncodeS2CMediaPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, streamType uint8, channelSeq uint16, mediaFlags uint8, speakerID int64, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	if len(payload) > MaxPayload(encrypted) {
		return nil, ErrPayloadTooLarge
	}
	body := make([]byte, S2CMediaHeaderSize+len(payload))
	body[0] = streamType
	binary.BigEndian.PutUint16(body[1:3], channelSeq)
	body[3] = mediaFlags
	binary.BigEndian.PutUint64(body[4:12], uint64(speakerID))
	copy(body[S2CMediaHeaderSize:], payload)
	return sealBodyPacket(sessionID, seq, encrypted, key, body)
}

// DecodeS2CPacket parses and (when encrypted) authenticates one s2c datagram.
func DecodeS2CPacket(packet []byte, encrypted bool, key []byte) (sessionID [16]byte, seq uint64, frame S2CFrame, ok bool) {
	sessionID, seq, body, ok := openBodyPacket(packet, encrypted, key)
	if !ok {
		return sessionID, seq, frame, false
	}
	frame, ok = parseS2CBody(body)
	return sessionID, seq, frame, ok
}

// DecodeC2SPacket parses and (when encrypted) authenticates one c2s datagram.
func DecodeC2SPacket(packet []byte, encrypted bool, key []byte) (sessionID [16]byte, seq uint64, frame C2SFrame, ok bool) {
	sessionID, seq, body, ok := openBodyPacket(packet, encrypted, key)
	if !ok {
		return sessionID, seq, frame, false
	}
	frame, ok = parseC2SBody(body)
	return sessionID, seq, frame, ok
}

// sealBodyPacket constructs a fresh AEAD (when encrypted) and seals body.
func sealBodyPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, body []byte) ([]byte, error) {
	if encrypted {
		gcm, err := newGCM(key)
		if err != nil {
			return nil, err
		}
		return buildBodyPacket(sessionID, seq, true, gcm, body)
	}
	return buildBodyPacket(sessionID, seq, false, nil, body)
}

// openBodyPacket validates the outer header and extracts/authenticates the inner body.
func openBodyPacket(packet []byte, encrypted bool, key []byte) (sessionID [16]byte, seq uint64, body []byte, ok bool) {
	sessionID, seq, ok = parseOuterHeader(packet)
	if !ok {
		return sessionID, seq, nil, false
	}
	if encrypted {
		if key == nil || len(packet) < MinPacketSize(true) {
			return sessionID, seq, nil, false
		}
		plaintext, err := Open(key, seq, packet[:HeaderSize], packet[HeaderSize:])
		if err != nil {
			return sessionID, seq, nil, false
		}
		return sessionID, seq, plaintext, true
	}
	if len(packet) < MinPacketSize(false) {
		return sessionID, seq, nil, false
	}
	return sessionID, seq, packet[HeaderSize:], true
}
