package realtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// TestCursorSignerFromSecretDetectsEpochChangedAcrossRestart proves that a
// stable Protocol v2 HKDF-derived cursor key lets a restarted process
// authenticate a prior epoch's cursor and return ErrCursorEpoch
// ("epoch_changed"), while strictly rejecting cross-server cursors with
// ErrCursorServer and tampered cursors with ErrInvalidCursor.
func TestCursorSignerFromSecretDetectsEpochChangedAcrossRestart(t *testing.T) {
	secret := []byte("super-secret-installation-jwt-key-32b")
	epoch1 := "11111111111111111111111111111111"
	epoch2 := "22222222222222222222222222222222"
	otherServerID := "00000000000000000000000000000099"

	signer1, err := realtime.NewCursorSignerFromSecret(testServerID, epoch1, secret)
	if err != nil {
		t.Fatal(err)
	}
	signer2, err := realtime.NewCursorSignerFromSecret(testServerID, epoch2, secret)
	if err != nil {
		t.Fatal(err)
	}
	otherServerSigner, err := realtime.NewCursorSignerFromSecret(otherServerID, epoch1, secret)
	if err != nil {
		t.Fatal(err)
	}

	cursor, err := signer1.Issue(42, realtime.Checkpoint{StreamEpoch: epoch1, GEID: 99}, 3)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signer1.Parse(42, testServerID, cursor)
	if err != nil || parsed.ServerID != testServerID || parsed.Checkpoint.GEID != 99 || parsed.VisibilityEpoch != 3 {
		t.Fatalf("Parse valid cursor = (%+v, %v)", parsed, err)
	}
	if _, err := signer2.Parse(42, testServerID, cursor); !errors.Is(err, realtime.ErrCursorEpoch) {
		t.Fatalf("Parse across restart epoch = %v, want ErrCursorEpoch", err)
	}
	if _, err := otherServerSigner.Parse(42, otherServerID, cursor); !errors.Is(err, realtime.ErrCursorServer) {
		t.Fatalf("Parse across servers = %v, want ErrCursorServer", err)
	}
	if _, err := signer1.Parse(42, otherServerID, cursor); !errors.Is(err, realtime.ErrCursorServer) {
		t.Fatalf("Parse with mismatched expected serverID = %v, want ErrCursorServer", err)
	}
	tampered := cursor[:len(cursor)-1] + "A"
	if tampered == cursor {
		tampered = cursor[:len(cursor)-1] + "B"
	}
	if _, err := signer2.Parse(42, testServerID, tampered); !errors.Is(err, realtime.ErrInvalidCursor) {
		t.Fatalf("Parse tampered cursor = %v, want ErrInvalidCursor", err)
	}
}

// TestPrivateAndInvisiblePresenceUpdatesAreUserTargeted verifies that presence
// changes whose public projection is identical (private activity edits,
// activity updates while invisible, and invisible->offline teardown) are
// delivered only to the subject's own connections without leaking timing
// side-channels to other users.
func TestPrivateAndInvisiblePresenceUpdatesAreUserTargeted(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{
			{ID: 1, Username: "alice", Nickname: "Alice"},
			{ID: 2, Username: "bob", Nickname: "Bob"},
		},
	}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSigner(testServerID, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	bus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, bus)
	if err != nil {
		t.Fatal(err)
	}
	sequencer := newWatchedSequencer(t, publication, func(err error) { t.Errorf("sequencer fatal: %v", err) })
	coordinator := realtime.NewConnectionCoordinator()
	publisher, err := realtime.NewConnectionStatePublisher(state, sequencer, coordinator)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = publisher.Close(ctx)
	})

	resAlice, err := coordinator.ReserveConnect(1, 1)
	if err != nil {
		t.Fatal(err)
	}
	refAlice, _, err := publisher.Activate(context.Background(), resAlice, lifecycleTransport{}, time.Now().Add(time.Hour).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}

	snapAlice, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	snapBob, err := strategy.CaptureSnapshot(2)
	if err != nil {
		t.Fatal(err)
	}
	aliceConn := newSyncConnectionRecorder(1, 1)
	bobConn := newSyncConnectionRecorder(2, 1)
	if _, err := strategy.OnSubscribe(aliceConn, 1, "sub-alice-000001", testServerID, snapAlice.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.OnSubscribe(bobConn, 1, "sub-bob-00000001", testServerID, snapBob.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	// Make Alice online before testing private activity & invisible transitions.
	if _, err := publisher.SetPresence(context.Background(), refAlice, "online", nil); err != nil {
		t.Fatal(err)
	}

	bobBaseline := len(bobConn.Batches())
	aliceBaseline := len(aliceConn.Batches())

	// 1) Alice sets a private activity while staying online: Bob must see NOTHING.
	if _, err := publisher.SetPresence(context.Background(), refAlice, "online", &realtime.PresenceActivity{
		Type:    "playing",
		Name:    "SecretGame",
		Privacy: "private",
	}); err != nil {
		t.Fatal(err)
	}
	if len(aliceConn.Batches()) != aliceBaseline+1 {
		t.Fatalf("alice batches after private activity = %d, want %d", len(aliceConn.Batches()), aliceBaseline+1)
	}
	var privateFrame realtime.WSFrame
	if err := json.Unmarshal(aliceConn.Batches()[aliceBaseline][0], &privateFrame); err != nil {
		t.Fatal(err)
	}
	var privateBody realtime.SnapshotUserPresence
	if err := json.Unmarshal(privateFrame.Body, &privateBody); err != nil {
		t.Fatal(err)
	}
	if privateFrame.Op != "event" || privateFrame.Name != "presence.updated" || privateFrame.Meta == nil || privateFrame.Meta.ServerID != testServerID || privateBody.ID != "1" || privateBody.Presence.Activity == nil || privateBody.Presence.Activity.Name != "SecretGame" {
		t.Fatalf("alice private activity frame = %+v body = %+v", privateFrame, privateBody)
	}
	if len(bobConn.Batches()) != bobBaseline {
		t.Fatalf("bob received %d side-channel batches on Alice's private activity", len(bobConn.Batches())-bobBaseline)
	}

	// 2) Alice switches online -> invisible: Bob sees offline ONCE as a flat SnapshotUserPresence.
	if _, err := publisher.SetPresence(context.Background(), refAlice, "invisible", nil); err != nil {
		t.Fatal(err)
	}
	if len(bobConn.Batches()) != bobBaseline+1 {
		t.Fatalf("bob batches after Alice went invisible = %d, want %d", len(bobConn.Batches()), bobBaseline+1)
	}
	var bobOfflineFrame realtime.WSFrame
	if err := json.Unmarshal(bobConn.Batches()[bobBaseline][0], &bobOfflineFrame); err != nil {
		t.Fatal(err)
	}
	var bobOfflineBody realtime.SnapshotUserPresence
	if err := json.Unmarshal(bobOfflineFrame.Body, &bobOfflineBody); err != nil {
		t.Fatal(err)
	}
	if bobOfflineFrame.Op != "event" || bobOfflineFrame.Name != "presence.updated" || bobOfflineBody.ID != "1" || bobOfflineBody.Presence.Status != "offline" || bobOfflineBody.Presence.Activity != nil {
		t.Fatalf("bob invisible projection = %+v body = %+v", bobOfflineFrame, bobOfflineBody)
	}
	bobAfterInvisible := len(bobConn.Batches())
	aliceAfterInvisible := len(aliceConn.Batches())

	// 3) Alice sets a public activity while invisible (Bob still sees offline): Bob must see NOTHING.
	if _, err := publisher.SetPresence(context.Background(), refAlice, "invisible", &realtime.PresenceActivity{
		Type:    "playing",
		Name:    "HiddenWhileInvisible",
		Privacy: "public",
	}); err != nil {
		t.Fatal(err)
	}
	if len(aliceConn.Batches()) != aliceAfterInvisible+1 {
		t.Fatalf("alice did not receive her own invisible activity update")
	}
	if len(bobConn.Batches()) != bobAfterInvisible {
		t.Fatalf("bob received side-channel batch while Alice was invisible")
	}

	// 4) Alice disconnects while invisible (invisible -> offline): Bob must STILL see NOTHING.
	coordinator.BeginDisconnect(refAlice, 1000, "eof")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if state.Current().Presence(1).Status == "offline" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if state.Current().Presence(1).Status != "offline" {
		t.Fatal("Alice did not converge to offline")
	}
	if len(bobConn.Batches()) != bobAfterInvisible {
		var leaked string
		for _, batch := range bobConn.Batches()[bobAfterInvisible:] {
			for _, item := range batch {
				var doc map[string]any
				_ = json.Unmarshal(item, &doc)
				leaked += fmt.Sprintf("%v ", doc)
			}
		}
		t.Fatalf("bob received side-channel disconnect event when Alice was invisible: %s", leaked)
	}
}
