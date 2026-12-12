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

// TestRealtimeHTTPAndWebSocketHandoff exercises metadata, a replace snapshot,
// connection.ready, replay-to-live handoff and a sequenced presence.set event.
func TestRealtimeHTTPAndWebSocketHandoff(t *testing.T) {
	app := newTestApp(t)
	_, token := activateAdmin(t, app)
	server := httptest.NewServer(app.Echo())
	defer server.Close()

	metadataResp, err := http.Get(server.URL + "/api/v1/metadata")
	if err != nil {
		t.Fatal(err)
	}
	defer metadataResp.Body.Close()
	var metadata struct {
		Code string `json:"code"`
		Data struct {
			ProtocolVersion int `json:"protocol_version"`
			Auth            struct {
				RegistrationMode   string `json:"registration_mode"`
				ActivationRequired bool   `json:"activation_required"`
			} `json:"auth"`
			AvatarBasePath string   `json:"avatar_base_path"`
			Features       []string `json:"features"`
			Voice          struct {
				Endpoint struct {
					Host string `json:"host"`
					Port int    `json:"port"`
				} `json:"endpoint"`
			} `json:"voice"`
		} `json:"data"`
	}
	if err := json.NewDecoder(metadataResp.Body).Decode(&metadata); err != nil {
		t.Fatal(err)
	}
	if metadataResp.StatusCode != http.StatusOK || metadata.Code != "ok" || metadata.Data.ProtocolVersion != 1 || metadata.Data.Auth.ActivationRequired || metadata.Data.AvatarBasePath != "/api/v1/avatars" || len(metadata.Data.Features) != 2 || metadata.Data.Features[0] != "voice" || metadata.Data.Features[1] != "temporary_channels" || metadata.Data.Voice.Endpoint.Host == "" || metadata.Data.Voice.Endpoint.Port == 0 {
		t.Fatalf("metadata = status:%d body:%+v", metadataResp.StatusCode, metadata)
	}

	snapshotRequest, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/state/snapshot", nil)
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
			Cursor string `json:"cursor"`
			State  struct {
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
	if snapshotResp.StatusCode != http.StatusOK || snapshot.Code != "ok" || snapshot.Data.Cursor == "" || snapshot.Data.State.Self.UserID == "" || snapshot.Data.State.Self.Username != "boss" || len(snapshot.Data.State.Self.ServerPermissions) != 1 || snapshot.Data.State.Self.ServerPermissions[0] != "*" {
		t.Fatalf("snapshot = status:%d body:%+v", snapshotResp.StatusCode, snapshot)
	}
	if snapshot.Data.State.Users == nil || snapshot.Data.State.Roles == nil || snapshot.Data.State.Groups == nil || snapshot.Data.State.Channels == nil || snapshot.Data.State.VoiceMemberships == nil {
		t.Fatalf("snapshot state collections must be JSON arrays: %+v", snapshot.Data.State)
	}
	if cacheControl := snapshotResp.Header.Get("Cache-Control"); cacheControl != "private, no-store" {
		t.Fatalf("snapshot Cache-Control = %q", cacheControl)
	}

	wsURL := "ws" + strings.TrimPrefix(server.URL, "http") + "/api/v1/ws"
	conn, response, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + token}})
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var ready struct {
		Type string `json:"type"`
		Data struct {
			ControlConnectionID string `json:"control_connection_id"`
			AccessExpiresInMS   int64  `json:"access_expires_in_ms"`
			ServerTime          int64  `json:"server_time"`
		} `json:"data"`
	}
	if err := conn.ReadJSON(&ready); err != nil {
		t.Fatal(err)
	}
	if ready.Type != "connection.ready" || len(ready.Data.ControlConnectionID) != 32 || ready.Data.AccessExpiresInMS <= 0 || ready.Data.ServerTime <= 0 {
		t.Fatalf("ready = %+v", ready)
	}
	if err := conn.WriteJSON(map[string]any{"type": "sync.hello", "data": map[string]any{"sync_id": 1, "cursor": snapshot.Data.Cursor}}); err != nil {
		t.Fatal(err)
	}

	seenComplete := false
	for !seenComplete {
		var frame struct {
			Type string `json:"type"`
			Data struct {
				SyncID int    `json:"sync_id"`
				Cursor string `json:"cursor"`
			} `json:"data"`
		}
		if err := conn.ReadJSON(&frame); err != nil {
			t.Fatal(err)
		}
		switch frame.Type {
		case "sync.replay":
		case "sync.complete":
			if frame.Data.SyncID != 1 || frame.Data.Cursor == "" {
				t.Fatalf("sync.complete = %+v", frame)
			}
			seenComplete = true
		default:
			t.Fatalf("unexpected sync frame = %+v", frame)
		}
	}

	if err := conn.WriteJSON(map[string]any{"type": "presence.set", "request_id": "presence-set-0001", "data": map[string]any{"status": "dnd"}}); err != nil {
		t.Fatal(err)
	}
	seenPresence := false
	seenAck := false
	for !seenPresence || !seenAck {
		var frame struct {
			Type      string          `json:"type"`
			RequestID string          `json:"request_id"`
			Data      json.RawMessage `json:"data"`
		}
		if err := conn.ReadJSON(&frame); err != nil {
			t.Fatal(err)
		}
		if frame.Type == "state.event" {
			var ev struct {
				EventType string `json:"event_type"`
				Payload   struct {
					User struct {
						Presence struct {
							Status string `json:"status"`
						} `json:"presence"`
					} `json:"user"`
				} `json:"payload"`
			}
			if err := json.Unmarshal(frame.Data, &ev); err != nil {
				t.Fatal(err)
			}
			if ev.EventType == "presence.updated" && ev.Payload.User.Presence.Status == "dnd" {
				seenPresence = true
			}
		}
		if frame.Type == "command.ok" && frame.RequestID == "presence-set-0001" {
			var ack struct {
				CommandType string `json:"command_type"`
				CommandID   string `json:"command_id"`
			}
			if err := json.Unmarshal(frame.Data, &ack); err != nil {
				t.Fatal(err)
			}
			if ack.CommandType != "presence.set" || ack.CommandID == "" {
				t.Fatalf("presence acknowledgement = %+v", ack)
			}
			seenAck = true
		}
	}
}
