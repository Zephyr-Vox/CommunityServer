package server_test

import (
	"net/http"
	"testing"
	"time"
)

// TestLivePublicChannelCreateDeleteDoesNotEmitVisibilityChurn verifies end-to-end
// that creating and deleting a public channel delivers channel.created and
// channel.deleted without triggering sync.resync_required or bumping a member's
// visibility epoch (so a pre-mutation cursor still replays cleanly).
func TestLivePublicChannelCreateDeleteDoesNotEmitVisibilityChurn(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)

	beforeCursor := snapshotCursor(t, run, member)
	conn, _ := openLiveWS(t, run, member)
	defer conn.Close()
	syncLiveWS(t, run, conn, beforeCursor)

	channelID := createLiveVoiceChannel(t, run, owner)
	status, hdr, body := liveRequest(t, run, http.MethodGet, run.serverPath("/channels/"+channelID), owner.token, "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("get channel status = %d, body = %s", status, body)
	}
	etag := hdr.Get("ETag")
	if etag == "" {
		t.Fatalf("get channel missing ETag header")
	}
	status, _, body = liveRequest(t, run, http.MethodDelete, run.serverPath("/channels/"+channelID), owner.token, "live-delete-ch-0001", "", http.Header{"If-Match": []string{etag}})
	if status != http.StatusNoContent {
		t.Fatalf("delete channel status = %d, body = %s", status, body)
	}

	var sawCreated, sawDeleted bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (!sawCreated || !sawDeleted) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatal(err)
		}
		if frame.Op == "event" && frame.Name == "sync.required" {
			t.Fatalf("unexpected sync.required on public channel create/delete: %s", frame.Body)
		}
		if frame.Op != "event" {
			continue
		}
		switch frame.Name {
		case "channel.created":
			sawCreated = true
		case "channel.deleted":
			sawDeleted = true
		}
	}
	if !sawCreated || !sawDeleted {
		t.Fatalf("sawCreated=%v sawDeleted=%v, want both true", sawCreated, sawDeleted)
	}

	// Prove visibility_epoch did not change: a second WS subscribing with the
	// pre-mutation cursor succeeds cleanly (no sync.resync_required) and replays
	// channel.deleted.
	conn2, _ := openLiveWS(t, run, member)
	defer conn2.Close()
	replayed := syncLiveWS(t, run, conn2, beforeCursor)
	if !containsString(replayed, "channel.deleted") {
		t.Fatalf("replayed from pre-mutation cursor = %v, want channel.deleted", replayed)
	}
}
