package realtime_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// TestVisibilityDiffIgnoresPublicChannelCreateAndDelete verifies that creating
// or deleting a public channel does not produce per-user visibility transitions
// or bump every user's visibility epoch, while toggling an existing channel
// between public and private still emits visibility revocations.
func TestVisibilityDiffIgnoresPublicChannelCreateAndDelete(t *testing.T) {
	base := &store.StateProjection{
		Users: []db.User{
			{ID: 1, Username: "alice", Nickname: "Alice"},
			{ID: 2, Username: "bob", Nickname: "Bob"},
		},
	}
	loader := &staticProjectionLoader{projection: base}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, func() int64 { return 100 })
	if err != nil {
		t.Fatal(err)
	}

	// 1) Create a public channel: must emit ONLY channel.created, 0 visibility.* events, epoch stays 0.
	withPublic := &store.StateProjection{
		Users: base.Users,
		Channels: []db.Channel{
			{ID: 10, Name: "Lobby", Mode: "voice", Visibility: "public", Capacity: 16, Version: 1},
		},
	}
	loader.projection = withPublic
	candCreate, err := state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resCreate, err := publication.Commit(realtime.PublicationRequest{
		Candidate:         candCreate,
		Events:            []realtime.StateEventTemplate{{EventType: "channel.created", Scope: realtime.Scope{Type: "channel", ID: 10}, Data: []byte(`{"id":"10"}`)}},
		VisibilityUserIDs: []int64{1, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resCreate.Events) != 1 || resCreate.Version.VisibilityEpoch(1) != 0 || resCreate.Version.VisibilityEpoch(2) != 0 {
		t.Fatalf("public channel create produced unexpected visibility fanout: events=%d ep1=%d ep2=%d", len(resCreate.Events), resCreate.Version.VisibilityEpoch(1), resCreate.Version.VisibilityEpoch(2))
	}

	// 2) Toggle existing channel public -> private: MUST bump visibility epoch to 1.
	withPrivate := &store.StateProjection{
		Users: base.Users,
		Channels: []db.Channel{
			{ID: 10, Name: "Lobby", Mode: "voice", Visibility: "private", Capacity: 16, Version: 2},
		},
	}
	loader.projection = withPrivate
	candPrivate, err := state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resPrivate, err := publication.Commit(realtime.PublicationRequest{
		Candidate:         candPrivate,
		Events:            []realtime.StateEventTemplate{{EventType: "channel.updated", Scope: realtime.Scope{Type: "channel", ID: 10}, Data: []byte(`{"id":"10"}`)}},
		VisibilityUserIDs: []int64{1, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if resPrivate.Version.VisibilityEpoch(1) != 1 || resPrivate.Version.VisibilityEpoch(2) != 1 {
		t.Fatalf("privatize epochs = (%d, %d), want (1, 1)", resPrivate.Version.VisibilityEpoch(1), resPrivate.Version.VisibilityEpoch(2))
	}

	// 3) Delete existing channel: must NOT bump visibility epoch further.
	loader.projection = base
	candDelete, err := state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resDelete, err := publication.Commit(realtime.PublicationRequest{
		Candidate:         candDelete,
		Events:            []realtime.StateEventTemplate{{EventType: "channel.deleted", Scope: realtime.Scope{Type: "channel", ID: 10}, Data: []byte(`{"id":"10"}`), DeliveryPolicy: realtime.StateDeliveryVisibleBefore, VisibleBeforeUserIDs: []int64{1, 2}}},
		VisibilityUserIDs: []int64{1, 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resDelete.Events) != 1 || resDelete.Version.VisibilityEpoch(1) != 1 || resDelete.Version.VisibilityEpoch(2) != 1 {
		t.Fatalf("channel delete produced unexpected visibility fanout: events=%d ep1=%d ep2=%d", len(resDelete.Events), resDelete.Version.VisibilityEpoch(1), resDelete.Version.VisibilityEpoch(2))
	}
}

// TestEventBusFanoutSharesBatchAcrossUserDevices verifies that per-subscription
// fanout locking delivers identical state frames to multiple WS devices of the
// same user and keeps independent users isolated from each other's gates.
func TestEventBusFanoutSharesBatchAcrossUserDevices(t *testing.T) {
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
	dev1 := newSyncConnectionRecorder(1, 1)
	dev2 := newSyncConnectionRecorder(1, 2)
	bob := newSyncConnectionRecorder(2, 1)
	if _, err := strategy.OnSubscribe(dev1, 1, "sub-dev1-0000001", testServerID, snapAlice.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.OnSubscribe(dev2, 1, "sub-dev2-0000001", testServerID, snapAlice.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.OnSubscribe(bob, 1, "sub-bob-00000001", testServerID, snapBob.Cursor, nil); err != nil {
		t.Fatal(err)
	}

	dev1Before := len(dev1.Batches())
	dev2Before := len(dev2.Batches())
	bobBefore := len(bob.Batches())

	if _, err := publisher.SetPresence(context.Background(), refAlice, "dnd", nil); err != nil {
		t.Fatal(err)
	}

	if len(dev1.Batches()) != dev1Before+1 || len(dev2.Batches()) != dev2Before+1 || len(bob.Batches()) != bobBefore+1 {
		t.Fatalf("batches dev1=%d dev2=%d bob=%d, want +1 each",
			len(dev1.Batches())-dev1Before, len(dev2.Batches())-dev2Before, len(bob.Batches())-bobBefore)
	}
	if string(dev1.Batches()[dev1Before][0]) != string(dev2.Batches()[dev2Before][0]) {
		t.Fatalf("same-user devices received mismatched frames:\ndev1=%s\ndev2=%s",
			dev1.Batches()[dev1Before][0], dev2.Batches()[dev2Before][0])
	}
	var ev realtime.WSFrame
	if err := json.Unmarshal(dev1.Batches()[dev1Before][0], &ev); err != nil {
		t.Fatal(err)
	}
	var userBody realtime.SnapshotUserPresence
	if err := json.Unmarshal(ev.Body, &userBody); err != nil {
		t.Fatal(err)
	}
	if ev.Op != "event" || ev.Name != "presence.updated" || ev.Meta == nil || ev.Meta.ServerID != testServerID || userBody.ID != "1" || userBody.Presence.Status != "dnd" {
		t.Fatalf("shared device presence frame = %+v body = %+v", ev, userBody)
	}
}
