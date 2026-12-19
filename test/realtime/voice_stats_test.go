package realtime_test

import (
	"encoding/json"
	"errors"
	"testing"

	"zephyr.vox/server/ce/internal/realtime"
)

func TestVoiceStatsFrameIsUniformTelemetry(t *testing.T) {
	var sessionID [16]byte
	sessionID[0] = 0xab
	congestion := "normal"
	const ts int64 = 1765864900000

	frame, err := realtime.NewVoiceStatsFrame(testServerID, sessionID, realtime.VoiceStatsData{
		PacketLossPct:   0.4,
		CongestionLevel: &congestion,
	}, ts)
	if err != nil {
		t.Fatal(err)
	}

	// Verify strict 5-key Protocol v2 framing (op/name/meta/body; id omitted on events; zero v1 type/data).
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(frame, &raw); err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"type", "request_id", "data", "id"} {
		if _, exists := raw[forbidden]; exists {
			t.Fatalf("voice.stats frame contains unexpected key %q: %s", forbidden, string(frame))
		}
	}
	if len(raw) != 4 {
		t.Fatalf("voice.stats key count = %d (%s), want 4 (op, name, meta, body)", len(raw), string(frame))
	}

	var envelope realtime.WSFrame
	if err := json.Unmarshal(frame, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Op != "event" || envelope.ID != "" || envelope.Name != "voice.stats" || envelope.Meta == nil {
		t.Fatalf("voice stats envelope = %+v", envelope)
	}
	if envelope.Meta.ServerID != testServerID || envelope.Meta.TS != ts || envelope.Meta.GEID != "" || envelope.Meta.Cursor != "" {
		t.Fatalf("voice stats meta = %+v", envelope.Meta)
	}

	var body realtime.VoiceStatsData
	if err := json.Unmarshal(envelope.Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.VoiceSessionID) != 32 || body.VoiceSessionID[:2] != "ab" || body.PacketLossPct != 0.4 {
		t.Fatalf("voice stats body = %+v", body)
	}
	if body.PacketsReceived != 0 || body.PacketsDropped != 0 || body.BitrateBPS != 0 {
		t.Fatalf("voice stats counters = %+v", body)
	}
	if body.JitterMS != nil || body.LatencyMS != nil || body.CongestionLevel == nil || *body.CongestionLevel != "normal" {
		t.Fatalf("voice stats optional fields = %+v", body)
	}

	// Explicit zero counters and explicit null unmeasured fields must both be present on the wire.
	var rawBody map[string]json.RawMessage
	if err := json.Unmarshal(envelope.Body, &rawBody); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"packets_received", "packets_dropped", "bitrate_bps"} {
		if string(rawBody[key]) != "0" {
			t.Fatalf("voice stats body[%q] = %s, want 0", key, string(rawBody[key]))
		}
	}
	for _, key := range []string{"jitter_ms", "latency_ms"} {
		if string(rawBody[key]) != "null" {
			t.Fatalf("voice stats body[%q] = %s, want null", key, string(rawBody[key]))
		}
	}

	// Zero serverTime defaults to current wall clock.
	defaultTSFrame, err := realtime.NewVoiceStatsFrame(testServerID, sessionID, realtime.VoiceStatsData{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var defaultEnv realtime.WSFrame
	if err := json.Unmarshal(defaultTSFrame, &defaultEnv); err != nil {
		t.Fatal(err)
	}
	if defaultEnv.Meta == nil || defaultEnv.Meta.TS <= 0 {
		t.Fatalf("default ts meta = %+v, want positive server time", defaultEnv.Meta)
	}

	// Invalid serverID or empty sessionID is rejected.
	if _, err := realtime.NewVoiceStatsFrame("", sessionID, realtime.VoiceStatsData{}, ts); !errors.Is(err, realtime.ErrInvalidConnection) {
		t.Fatalf("empty serverID err = %v, want ErrInvalidConnection", err)
	}
	if _, err := realtime.NewVoiceStatsFrame(testServerID, [16]byte{}, realtime.VoiceStatsData{}, ts); !errors.Is(err, realtime.ErrInvalidConnection) {
		t.Fatalf("empty sessionID err = %v, want ErrInvalidConnection", err)
	}
}
