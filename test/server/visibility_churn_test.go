package server_test

import (
	"net/http"
	"testing"
	"time"
)

// TestLivePublicChannelCreateDeleteDoesNotEmitVisibilityChurn verifies end-to-end
// that creating and deleting a public channel delivers channel.created and
// channel.deleted without triggering visibility.channel.gained/lost events or
// bumping a member's visibility epoch.
func TestLivePublicChannelCreateDeleteDoesNotEmitVisibilityChurn(t *testing.T) {
	run := startLiveRun(t)
	owner, member := bootstrapLiveUsers(t, run)

	beforeSnap := snapshotVisibilityEpoch(t, run, member)
	cursor := snapshotCursor(t, run, member)
	conn, _ := openLiveWS(t, run, member)
	defer conn.Close()
	syncLiveWS(t, conn, cursor)

	channelID := createLiveVoiceChannel(t, run, owner)
	status, hdr, body := liveRequest(t, run, http.MethodGet, "/api/v0/channels/"+channelID, owner.token, "", "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("get channel status = %d, body = %s", status, body)
	}
	etag := hdr.Get("ETag")
	if etag == "" {
		t.Fatalf("get channel missing ETag header")
	}
	status, _, body = liveRequest(t, run, http.MethodDelete, "/api/v0/channels/"+channelID, owner.token, "live-delete-ch-0001", "", "", http.Header{"If-Match": []string{etag}})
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
		if frame.Type != "state.event" {
			continue
		}
		switch frame.EventType {
		case "visibility.channel.gained", "visibility.channel.lost", "visibility.group.gained", "visibility.group.lost":
			t.Fatalf("unexpected visibility churn event %q on public channel create/delete", frame.EventType)
		case "channel.created":
			sawCreated = true
		case "channel.deleted":
			sawDeleted = true
		}
	}
	if !sawCreated || !sawDeleted {
		t.Fatalf("sawCreated=%v sawDeleted=%v, want both true", sawCreated, sawDeleted)
	}
	afterSnap := snapshotVisibilityEpoch(t, run, member)
	if afterSnap != beforeSnap {
		t.Fatalf("member visibility_epoch changed from %d to %d on public channel create/delete", beforeSnap, afterSnap)
	}
}

// snapshotVisibilityEpoch fetches the member's current snapshot visibility_epoch.
func snapshotVisibilityEpoch(t *testing.T, run *liveRun, user liveUser) uint64 {
	t.Helper()
	status, _, body := liveRequest(t, run, http.MethodGet, "/api/v0/state/snapshot", user.token, "", "", "", nil)
	if status != http.StatusOK {
		t.Fatalf("snapshot status = %d, body = %s", status, body)
	}
	data := liveData[struct {
		VisibilityEpoch uint64 `json:"visibility_epoch"`
	}](t, body)
	return data.VisibilityEpoch
}
