package realtime

import (
	"encoding/hex"
	"time"
)

// VoiceStatsData is the latest-only diagnostic payload for the subject's own
// voice session. Measured counters always serialize explicitly (including 0),
// while unmeasured metrics serialize as null.
type VoiceStatsData struct {
	VoiceSessionID  string  `json:"voice_session_id"`
	PacketsReceived uint64  `json:"packets_received"`
	PacketsDropped  uint64  `json:"packets_dropped"`
	PacketLossPct   float64 `json:"packet_loss_percent"`
	BitrateBPS      uint64  `json:"bitrate_bps"`
	JitterMS        *int64  `json:"jitter_ms"`
	LatencyMS       *int64  `json:"latency_ms"`
	CongestionLevel *string `json:"congestion_level"`
}

// NewVoiceStatsFrame encodes a Protocol v2 5-key WebSocket telemetry frame. It
// does not allocate a GEID or enter the replay ring; each connection keeps only
// its newest pending copy in the droppable WebSocket telemetry lane.
func NewVoiceStatsFrame(serverID string, sessionID [16]byte, data VoiceStatsData, serverTime int64) ([]byte, error) {
	if !validServerID(serverID) || sessionID == [16]byte{} {
		return nil, ErrInvalidConnection
	}
	if data.VoiceSessionID == "" {
		data.VoiceSessionID = hex.EncodeToString(sessionID[:])
	}
	if serverTime == 0 {
		serverTime = time.Now().UnixMilli()
	}
	return encodeWSFrame("event", "", "voice.stats", &WSFrameMeta{
		ServerID: serverID,
		TS:       serverTime,
	}, data)
}
