package protocol

import "encoding/binary"

// Packet layout (ZVX2 Protocol v2):
//
// Outer header (30 bytes, plaintext + AES-256-GCM AAD):
//
//	0..4    magic      = "ZVX2" (4B)
//	4       version    = 2      (1B)
//	5       flags      = 0      (1B, reserved, must be 0)
//	6..22   session_id = raw 16B
//	22..30  seq        = uint64 BE (>= 1, strictly monotonic per direction)
//
// Encrypted body (plaintext mode omits AEAD; encrypted mode appends 16B GCM tag):
//
//	[Control frame] byte[0] == 0 (2B header):
//	  0     stream_type = 0 (1B)
//	  1     control_op  (1B):
//	          0x01 PING            (c2s: 8B client_ts_ms uint64 BE)
//	          0x02 PONG            (s2c: 8B echoed client_ts_ms uint64 BE)
//	          0x03 PATH_CHALLENGE  (s2c: 16B random token + 1B purpose: 0=validate_path, 1=rtt_probe)
//	          0x04 PATH_RESPONSE   (c2s: 16B echoed token)
//	          0x05 REVOCATION      (s2c: 1B RevocationReason)
//	          0x06 BYE             (c2s: 0B)
//	          0x07 PATH_CONFIRMED  (s2c: 0B; sent ONLY for purpose=0 validation/migration)
//	  2..n  control_payload
//
//	[c2s media frame] byte[0] in 1..255 (8B header):
//	  0     stream_type  (1B, registered stream id)
//	  1     codec_id     (1B, registered codec id, e.g. 1=opus)
//	  2     ptime_ms     (1B, frame duration in ms: 10 | 20 | 40 | 60)
//	  3     media_flags  (1B, reserved, must be 0)
//	  4..6  stream_epoch (uint16 BE; sender increments on codec/ptime/encoder reset)
//	  6..8  channel_seq  (uint16 BE; per-stream media packet counter)
//	  8..n  media_payload (1..=MaxPayload bytes)
//
//	[s2c media frame] byte[0] in 1..255 (16B header):
//	  0..8   exact 8B media header copied from sender
//	  8..16  speaker_id  (uint64 BE, positive Snowflake)
//	  16..n  media_payload (1..=MaxPayload bytes)
const (
	// Magic identifies a ZephyrVox Protocol v2 voice datagram.
	Magic = "ZVX2"

	// ProtocolVersion is the fixed outer protocol version carried in every datagram.
	ProtocolVersion = 2

	// HeaderSize is the fixed outer header: magic + version + flags + session id + seq.
	HeaderSize = 30
	// ControlHeaderSize is the 2-byte inner header of type-0 control frames.
	ControlHeaderSize = 2
	// C2SMediaHeaderSize is the 8-byte inner header of c2s media frames.
	C2SMediaHeaderSize = 8
	// S2CMediaHeaderSize is the 16-byte inner header of s2c media frames.
	S2CMediaHeaderSize = 16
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
	MaxPayloadEncrypted = MaxPacketSize - HeaderSize - S2CMediaHeaderSize - TagSize // 1138
	MaxPayloadPlaintext = MaxPacketSize - HeaderSize - S2CMediaHeaderSize           // 1154

	// ControlChannelType reserves stream_type 0 for transport control frames.
	ControlChannelType uint8 = 0
	// HeartbeatChannelType is an alias for ControlChannelType.
	HeartbeatChannelType uint8 = ControlChannelType

	// CodecIDOpus is the numeric codec identifier for Opus (48 kHz stereo).
	CodecIDOpus uint8 = 1

	// PathTokenSize is the fixed byte length of a PATH_CHALLENGE/PATH_RESPONSE nonce.
	PathTokenSize = 16
	// PathChallengePayloadSize is the 16-byte random token plus 1-byte purpose.
	PathChallengePayloadSize = PathTokenSize + 1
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

// PathChallengePurpose distinguishes return-routability path validation from
// periodic RTT probing on an already validated peer path.
type PathChallengePurpose uint8

const (
	// PathPurposeValidate validates an initial or migrated UDP peer address;
	// answering with PATH_RESPONSE promotes the peer and emits PATH_CONFIRMED.
	PathPurposeValidate PathChallengePurpose = 0
	// PathPurposeRTTProbe measures RTT on an already validated peer address;
	// answering updates RTT metrics without emitting PATH_CONFIRMED.
	PathPurposeRTTProbe PathChallengePurpose = 1
)

// MediaHeader is the explicit 8-byte ZVX2 media header carried in both c2s and
// s2c media frames so receivers never need to inspect raw codec payloads.
type MediaHeader struct {
	StreamType  uint8
	CodecID     uint8
	PtimeMS     uint8
	MediaFlags  uint8
	StreamEpoch uint16
	ChannelSeq  uint16
}

// ValidCodecID reports whether codecID is a supported ZVX2 media codec.
func ValidCodecID(codecID uint8) bool {
	return codecID == CodecIDOpus
}

// ValidPtimeMS reports whether ptimeMS is one of the negotiated Opus frame
// durations advertised in Protocol v2 discovery metadata.
func ValidPtimeMS(ptimeMS uint8) bool {
	switch ptimeMS {
	case 10, 20, 40, 60:
		return true
	default:
		return false
	}
}

// C2SFrame is one decoded client-to-server ZVX2 inner frame.
type C2SFrame struct {
	Control   bool
	ControlOp ControlOp
	Media     MediaHeader
	Payload   []byte
}

// S2CFrame is one decoded server-to-client ZVX2 inner frame.
type S2CFrame struct {
	Control   bool
	ControlOp ControlOp
	Media     MediaHeader
	SpeakerID int64
	Payload   []byte
}

// MaxPayload returns the maximum media payload size for one datagram in the
// given mode. Clients receive this value in voice.join / voice.attach.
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

// MinPacketSize returns the smallest structurally valid ZVX2 datagram.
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

// putMediaHeader writes the fixed 8-byte media header to dst.
func putMediaHeader(dst []byte, h MediaHeader) {
	dst[0] = h.StreamType
	dst[1] = h.CodecID
	dst[2] = h.PtimeMS
	dst[3] = h.MediaFlags
	binary.BigEndian.PutUint16(dst[4:6], h.StreamEpoch)
	binary.BigEndian.PutUint16(dst[6:8], h.ChannelSeq)
}

// readMediaHeader reads an 8-byte media header from src.
func readMediaHeader(src []byte) MediaHeader {
	return MediaHeader{
		StreamType:  src[0],
		CodecID:     src[1],
		PtimeMS:     src[2],
		MediaFlags:  src[3],
		StreamEpoch: binary.BigEndian.Uint16(src[4:6]),
		ChannelSeq:  binary.BigEndian.Uint16(src[6:8]),
	}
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
		Media:   readMediaHeader(body[:C2SMediaHeaderSize]),
		Payload: body[C2SMediaHeaderSize:],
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
		Media:     readMediaHeader(body[:C2SMediaHeaderSize]),
		SpeakerID: int64(binary.BigEndian.Uint64(body[8:16])),
		Payload:   body[S2CMediaHeaderSize:],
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

// EncodeC2SMediaPacket assembles an 8-byte-header ZVX2 c2s media datagram.
func EncodeC2SMediaPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, header MediaHeader, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	if len(payload) > MaxPayload(encrypted) {
		return nil, ErrPayloadTooLarge
	}
	body := make([]byte, C2SMediaHeaderSize+len(payload))
	putMediaHeader(body[:C2SMediaHeaderSize], header)
	copy(body[C2SMediaHeaderSize:], payload)
	return sealBodyPacket(sessionID, seq, encrypted, key, body)
}

// EncodeS2CMediaPacket assembles a 16-byte-header ZVX2 s2c media datagram.
func EncodeS2CMediaPacket(sessionID [16]byte, seq uint64, encrypted bool, key []byte, header MediaHeader, speakerID int64, payload []byte) ([]byte, error) {
	if seq == 0 {
		return nil, ErrSequenceZero
	}
	if len(payload) > MaxPayload(encrypted) {
		return nil, ErrPayloadTooLarge
	}
	body := make([]byte, S2CMediaHeaderSize+len(payload))
	putMediaHeader(body[:C2SMediaHeaderSize], header)
	binary.BigEndian.PutUint64(body[8:16], uint64(speakerID))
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
