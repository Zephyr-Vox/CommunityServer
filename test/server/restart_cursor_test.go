package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/server"
)

// startLiveRunInDir starts a real HTTP/WS/UDP application process backed by an
// existing data directory so restart tests can reuse the same SQLite DB and
// JWTSecret across process lifetimes.
func startLiveRunInDir(t *testing.T, dir string, activate bool) *liveRun {
	t.Helper()
	cfg := testConfig(dir, freePort(t))
	cfg.Server.VoicePort = freeUDPPort(t)
	app, err := server.New(cfg, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	var activationCode string
	if activate {
		var ok bool
		activationCode, ok, err = app.EnsureActivationCode(context.Background())
		if err != nil || !ok {
			app.Close()
			t.Fatalf("EnsureActivationCode = (_, %v, %v)", ok, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- app.Run(ctx) }()
	run := &liveRun{
		app:            app,
		cfg:            cfg,
		baseURL:        "http://" + net.JoinHostPort(cfg.Server.Host, fmt.Sprint(cfg.Server.HTTPPort)),
		serverID:       app.ServerID(),
		client:         &http.Client{Timeout: 3 * time.Second},
		activationCode: activationCode,
	}
	var stopOnce sync.Once
	var stopErr error
	run.stop = func() error {
		stopOnce.Do(func() {
			cancel()
			select {
			case runErr := <-done:
				stopErr = runErr
			case <-time.After(15 * time.Second):
				stopErr = errors.New("server Run did not stop within 15 seconds")
			}
			stopErr = errors.Join(stopErr, app.Close())
		})
		return stopErr
	}
	t.Cleanup(func() {
		if err := run.stop(); err != nil {
			t.Errorf("live server cleanup: %v", err)
		}
	})
	waitReady(t, run.client, run.baseURL)
	return run
}

// TestServerRestartCursorReturnsEpochChangedNotInvalidCursor verifies end-to-end
// that deriving the Protocol v2 cursor HMAC key from cfg.JWTSecret via HKDF lets
// a restarted server verify pre-restart cursors and return op:"err"
// sync.resync_required with reason "epoch_changed" instead of "invalid_cursor".
func TestServerRestartCursorReturnsEpochChangedNotInvalidCursor(t *testing.T) {
	dir := t.TempDir()

	run1 := startLiveRunInDir(t, dir, true)
	owner, _ := bootstrapLiveUsers(t, run1)
	preRestartCursor := snapshotCursor(t, run1, owner)
	if err := run1.stop(); err != nil {
		t.Fatalf("stop first server: %v", err)
	}

	run2 := startLiveRunInDir(t, dir, false)
	conn, _ := openLiveWS(t, run2, owner)
	defer conn.Close()

	const cmdID = "restart-sync-sub-01"
	if err := conn.WriteJSON(map[string]any{
		"op":   "cmd",
		"id":   cmdID,
		"name": "sync.subscribe",
		"meta": map[string]any{"server_id": run2.serverID},
		"body": map[string]any{"cursor": preRestartCursor},
	}); err != nil {
		t.Fatal(err)
	}
	frame, err := readLiveWSFrame(conn, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if frame.Op != "err" || frame.ID != cmdID || frame.Name != "sync.subscribe" {
		t.Fatalf("frame = %+v, want err sync.subscribe (body=%s)", frame, frame.Body)
	}
	var errBody struct {
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
		Details   struct {
			Reason string `json:"reason"`
		} `json:"details"`
	}
	if err := json.Unmarshal(frame.Body, &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody.Code != "sync.resync_required" || !errBody.Retryable || errBody.Details.Reason != "epoch_changed" {
		t.Fatalf("sync.subscribe err = %+v, want retryable sync.resync_required(epoch_changed)", errBody)
	}
}
