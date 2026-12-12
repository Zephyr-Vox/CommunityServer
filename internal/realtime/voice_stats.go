package realtime

import (
	"encoding/hex"
	"encoding/json"
	"time"
)

// VoiceStatsData is the latest-only diagnostic payload for the subject's own
// voice session. Measured counters always serialize explicitly (including 0),
// while unmeasured metrics serialize as null.
type VoiceStatsData struct {
	VoiceSessionID  string  `json:"voice_session_id"`
	ServerTime      int64   `json:"server_time"`
	PacketsReceived uint64  `json:"packets_received"`
	PacketsDropped  uint64  `json:"packets_dropped"`
	PacketLossPct   float64 `json:"packet_loss_percent"`
	BitrateBPS      uint64  `json:"bitrate_bps"`
	JitterMS        *int64  `json:"jitter_ms"`
	LatencyMS       *int64  `json:"latency_ms"`
	CongestionLevel *string `json:"congestion_level"`
}

// NewVoiceStatsFrame encodes a uniform v1 WebSocket telemetry frame. It does
// not allocate a geid or enter the replay ring; each connection keeps only its
// newest pending copy in the WebSocket telemetry lane.
func NewVoiceStatsFrame(sessionID [16]byte, data VoiceStatsData) ([]byte, error) {
	if sessionID == [16]byte{} {
		return nil, ErrInvalidConnection
	}
	if data.VoiceSessionID == "" {
		data.VoiceSessionID = hex.EncodeToString(sessionID[:])
	}
	if data.ServerTime == 0 {
		data.ServerTime = time.Now().UnixMilli()
	}
	return json.Marshal(struct {
		Type string         `json:"type"`
		Data VoiceStatsData `json:"data"`
	}{
		Type: "voice.stats",
		Data: data,
	})
}
