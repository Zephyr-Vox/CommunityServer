package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// TestRealtimeHTTPAndWebSocketHandoff exercises Protocol v2 metadata, a
// server-scoped snapshot, connection.ready, sync.subscribe replay-to-live
// handoff, and causal FIFO ordering of presence.set (event written strictly
// before op:"ok").
func TestRealtimeHTTPAndWebSocketHandoff(t *testing.T) {
	app := newTestApp(t)
	_, token := activateAdmin(t, app)
	srv := httptest.NewServer(app.Echo())
	defer srv.Close()

	metadataResp, err := http.Get(srv.URL + "/api/v2/metadata")
	if err != nil {
		t.Fatal(err)
	}
	defer metadataResp.Body.Close()
	var metadata struct {
		Code string `json:"code"`
		Data struct {
			ProtocolVersion int    `json:"protocol_version"`
			Topology        string `json:"topology"`
			DefaultServer   *struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"default_server"`
			Auth struct {
				RegistrationMode   string `json:"registration_mode"`
				ActivationRequired bool   `json:"activation_required"`
			} `json:"auth"`
			MediaBaseURL string   `json:"media_base_url"`
			Features     []string `json:"features"`
			Realtime     struct {
				WSURL               string `json:"ws_url"`
				MaxInflightCommands int    `json:"max_inflight_commands"`
			} `json:"realtime"`
			Voice map[string]any `json:"voice"`
		} `json:"data"`
	}
	if err := json.NewDecoder(metadataResp.Body).Decode(&metadata); err != nil {
		t.Fatal(err)
	}
	if metadataResp.StatusCode != http.StatusOK || metadata.Code != "ok" || metadata.Data.ProtocolVersion != 2 || metadata.Data.Topology != "community" || metadata.Data.DefaultServer == nil || metadata.Data.DefaultServer.ID != app.ServerID() || metadata.Data.Auth.ActivationRequired || metadata.Data.MediaBaseURL != "/api/v2/media" || metadata.Data.Realtime.WSURL != "/api/v2/ws" || metadata.Data.Realtime.MaxInflightCommands != 16 || len(metadata.Data.Features) != 2 {
		t.Fatalf("metadata = status:%d body:%+v", metadataResp.StatusCode, metadata)
	}
	if _, hasStaticEndpoint := metadata.Data.Voice["endpoint"]; hasStaticEndpoint {
		t.Fatalf("Protocol v2 metadata.voice must NOT advertise a static endpoint: %+v", metadata.Data.Voice)
	}

	snapshotRequest, err := http.NewRequest(http.MethodGet, srv.URL+serverPath(app, "/snapshot"), nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshotRequest.Header.Set("Authorization", "Bearer "+token)
	snapshotResp, err := http.DefaultClient.Do(snapshotRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer snapshotResp.Body.Close()
	var snapshot struct {
		Code string `json:"code"`
		Data struct {
			ServerID string `json:"server_id"`
			Cursor   string `json:"cursor"`
			State    struct {
				Users            []json.RawMessage `json:"users"`
				Roles            []json.RawMessage `json:"roles"`
				Groups           []json.RawMessage `json:"groups"`
				Channels         []json.RawMessage `json:"channels"`
				VoiceMemberships []json.RawMessage `json:"voice_memberships"`
				Self             struct {
					UserID            string   `json:"user_id"`
					Username          string   `json:"username"`
					ServerPermissions []string `json:"server_permissions"`
				} `json:"self"`
			} `json:"state"`
		} `json:"data"`
	}
	if err := json.NewDecoder(snapshotResp.Body).Decode(&snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshotResp.StatusCode != http.StatusOK || snapshot.Code != "ok" || snapshot.Data.ServerID != app.ServerID() || snapshot.Data.Cursor == "" || snapshot.Data.State.Self.UserID == "" || snapshot.Data.State.Self.Username != "boss" || len(snapshot.Data.State.Self.ServerPermissions) != 1 || snapshot.Data.State.Self.ServerPermissions[0] != "*" {
		t.Fatalf("snapshot = status:%d body:%+v", snapshotResp.StatusCode, snapshot)
	}
	if snapshot.Data.State.Users == nil || snapshot.Data.State.Roles == nil || snapshot.Data.State.Groups == nil || snapshot.Data.State.Channels == nil || snapshot.Data.State.VoiceMemberships == nil {
		t.Fatalf("snapshot state collections must be JSON arrays: %+v", snapshot.Data.State)
	}
	if cacheControl := snapshotResp.Header.Get("Cache-Control"); cacheControl != "private, no-store" {
		t.Fatalf("snapshot Cache-Control = %q", cacheControl)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v2/ws"
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + token}})
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var ready liveWSFrame
	if err := conn.ReadJSON(&ready); err != nil {
		t.Fatal(err)
	}
	var readyBody struct {
		ControlConnectionID string `json:"control_connection_id"`
		AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
		ServerTime          int64  `json:"server_time"`
	}
	if err := json.Unmarshal(ready.Body, &readyBody); err != nil {
		t.Fatal(err)
	}
	if ready.Op != "event" || ready.Name != "connection.ready" || len(readyBody.ControlConnectionID) != 32 || readyBody.AccessExpiresInMS <= 0 || readyBody.ServerTime <= 0 {
		t.Fatalf("ready = %+v body=%+v", ready, readyBody)
	}

	const subID = "handoff-subscribe-01"
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   subID,
		"name": "sync.subscribe",
		"meta": map[string]any{"server_id": app.ServerID()},
		"body": map[string]any{"cursor": snapshot.Data.Cursor},
	}); err != nil {
		t.Fatal(err)
	}

	seenComplete := false
	for !seenComplete {
		frame, err := readLiveWSFrame(conn, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case frame.Op == "event" && frame.Name == "sync.replay":
		case frame.Op == "ok" && frame.ID == subID && frame.Name == "sync.subscribe":
			if frame.Meta == nil || frame.Meta.Cursor == "" || frame.Meta.ServerID != app.ServerID() {
				t.Fatalf("sync.subscribe ok = %+v", frame)
			}
			seenComplete = true
		default:
			t.Fatalf("unexpected sync frame = %+v", frame)
		}
	}

	// Send presence.set and verify causal FIFO ordering: presence.updated event
	// MUST arrive strictly BEFORE op:"ok".
	const presID = "presence-set-0001"
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   presID,
		"name": "presence.set",
		"body": map[string]any{"status": "dnd"},
	}); err != nil {
		t.Fatal(err)
	}
	seenPresence := false
	seenAck := false
	for !seenAck {
		frame, err := readLiveWSFrame(conn, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "event" && frame.Name == "presence.updated" {
			var ev struct {
				Presence struct {
					Status string `json:"status"`
				} `json:"presence"`
			}
			if err := json.Unmarshal(frame.Body, &ev); err != nil {
				t.Fatal(err)
			}
			if ev.Presence.Status == "dnd" {
				seenPresence = true
			}
		}
		if frame.Op == "ok" && frame.ID == presID {
			if !seenPresence {
				t.Fatal("causal FIFO violation: op:\"ok\" for presence.set arrived before presence.updated event")
			}
			if frame.Name != "presence.set" || frame.Meta == nil || frame.Meta.CommandID == "" {
				t.Fatalf("presence acknowledgement = %+v", frame)
			}
			seenAck = true
		}
	}
}
