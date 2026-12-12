package realtime_test

import (
	"encoding/json"
	"testing"

	"zephyr.vox/server/ce/internal/realtime"
)

func TestVoiceStatsFrameIsUniformTelemetry(t *testing.T) {
	var sessionID [16]byte
	sessionID[0] = 0xab
	congestion := "normal"
	frame, err := realtime.NewVoiceStatsFrame(sessionID, realtime.VoiceStatsData{
		PacketLossPct:   0.4,
		CongestionLevel: &congestion,
	})
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Type string `json:"type"`
		Data struct {
			VoiceSessionID  string  `json:"voice_session_id"`
			ServerTime      int64   `json:"server_time"`
			PacketsReceived uint64  `json:"packets_received"`
			JitterMS        *int64  `json:"jitter_ms"`
			LatencyMS       *int64  `json:"latency_ms"`
			CongestionLevel *string `json:"congestion_level"`
		} `json:"data"`
	}
	if err := json.Unmarshal(frame, &document); err != nil {
		t.Fatal(err)
	}
	if document.Type != "voice.stats" || len(document.Data.VoiceSessionID) != 32 || document.Data.VoiceSessionID[:2] != "ab" || document.Data.ServerTime <= 0 {
		t.Fatalf("voice stats envelope = %+v", document)
	}
	if document.Data.JitterMS != nil || document.Data.LatencyMS != nil || document.Data.CongestionLevel == nil || *document.Data.CongestionLevel != "normal" {
		t.Fatalf("voice stats fields = %+v", document.Data)
	}
}
