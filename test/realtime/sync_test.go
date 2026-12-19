package realtime_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

func TestFullSnapshotSyncCapturesAndCompletesSubscribe(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{{ID: 1, AuthSource: store.AuthSourceZephyrPass, Username: "alice", Nickname: "Alice"}},
		Roles: []db.Role{
			{Key: "owner", DisplayName: "Owner", Rank: 1000000, Builtin: 1, Immutable: 1, Version: 1},
			{Key: "member", DisplayName: "Member", Rank: 10, Builtin: 1, Immutable: 0, Version: 1},
		},
		Bindings: []db.UserRoleBinding{
			{ID: 1, UserID: 1, RoleKey: "member", ScopeType: "server"},
		},
		Configs: []db.ScopePermissionConfig{
			{ScopeType: "server", Config: `{"member":["channel.read"]}`, Version: 1},
		},
		Mutes: []db.ModerationMute{
			{ID: 200, ScopeType: "server", UserID: 1, Kind: "text", Reason: "spam", CreatedAt: 10, Version: 1},
		},
	}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, func() int64 { return 1000 })
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.ServerID != testServerID || snapshot.Cursor == "" || snapshot.StreamEpoch != testEpoch || snapshot.GEID != "0" || snapshot.StateVersion != "0" || snapshot.ServerTime != 1000 {
		t.Fatalf("snapshot envelope = %+v", snapshot)
	}
	if snapshot.State.Server.ID != testServerID || snapshot.State.Self.UserID != "1" || snapshot.State.Self.AuthSource != store.AuthSourceZephyrPass || snapshot.State.Self.Username != "alice" {
		t.Fatalf("snapshot self/server = %+v", snapshot.State)
	}
	if len(snapshot.State.Self.ActiveMutes) != 1 || snapshot.State.Self.ActiveMutes[0].Scope != (realtime.ScopeDTO{Kind: "server"}) {
		t.Fatalf("snapshot active mutes = %+v", snapshot.State.Self.ActiveMutes)
	}
	if len(snapshot.State.Roles) != 2 || !snapshot.State.Roles[1].Immutable || !snapshot.State.Roles[1].Builtin {
		t.Fatalf("snapshot roles = %+v", snapshot.State.Roles)
	}
	self, err := strategy.CaptureSelf(1)
	if err != nil {
		t.Fatal(err)
	}
	if self.UserID != snapshot.State.Self.UserID || self.AuthSource != store.AuthSourceZephyrPass || len(self.ActiveMutes) != 1 {
		t.Fatalf("CaptureSelf = %+v", self)
	}

	connection := newSyncConnectionRecorder(1, 1)
	const cmdID = "cmd-sub-00000001"
	sub, err := strategy.OnSubscribe(connection, 1, cmdID, testServerID, snapshot.Cursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sub.RequiredReason != "" || sub.StreamEpoch != testEpoch || sub.GEID != 0 || sub.Cursor == "" {
		t.Fatalf("subscribe result = %+v", sub)
	}
	batches := connection.Batches()
	if len(batches) != 1 || len(batches[0]) != 1 {
		t.Fatalf("sync batches = %+v, want one ok frame", batches)
	}
	var okFrame realtime.WSFrame
	if err := json.Unmarshal(batches[0][0], &okFrame); err != nil {
		t.Fatal(err)
	}
	if okFrame.Op != "ok" || okFrame.ID != cmdID || okFrame.Name != "sync.subscribe" || okFrame.Meta == nil {
		t.Fatalf("sync.subscribe ok frame = %+v", okFrame)
	}
	if okFrame.Meta.ServerID != testServerID || okFrame.Meta.StreamEpoch != testEpoch || okFrame.Meta.GEID != "0" || okFrame.Meta.Cursor == "" {
		t.Fatalf("sync.subscribe ok meta = %+v", okFrame.Meta)
	}
	var okBody struct {
		StateVersion string `json:"state_version"`
	}
	if err := json.Unmarshal(okFrame.Body, &okBody); err != nil {
		t.Fatal(err)
	}
	if okBody.StateVersion != "0" {
		t.Fatalf("sync.subscribe ok body = %+v", okBody)
	}
}

func TestFullSnapshotSyncRequiresInvalidAndCrossServerCursor(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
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
	key := make([]byte, 32)
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, key)
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	connection := newSyncConnectionRecorder(1, 1)
	res, err := strategy.OnSubscribe(connection, 1, "cmd-bad-cursor01", testServerID, "invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequiredReason != "invalid_cursor" || res.StreamEpoch != testEpoch || len(connection.Batches()) != 0 {
		t.Fatalf("invalid cursor subscribe = %+v", res)
	}

	// Cursor signed for another server with the same key/epoch must also be rejected.
	otherSigner, err := realtime.NewCursorSignerWithKey("00000000000000000000000000000099", testEpoch, key)
	if err != nil {
		t.Fatal(err)
	}
	otherCursor, err := otherSigner.Issue(1, realtime.Checkpoint{StreamEpoch: testEpoch, GEID: 0}, 0)
	if err != nil {
		t.Fatal(err)
	}
	resCross, err := strategy.OnSubscribe(connection, 2, "cmd-cross-srv001", testServerID, otherCursor, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resCross.RequiredReason != "invalid_cursor" || len(connection.Batches()) != 0 {
		t.Fatalf("cross-server cursor subscribe = %+v", resCross)
	}
}

func TestFullSnapshotSyncOrdersReplayOKAndConcurrentLiveEvent(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
	}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, func() int64 { return 100 })
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	publishSyncEvent(t, state, publication, "server.first")

	registered := make(chan struct{})
	release := make(chan struct{})
	strategy.SetHook(func(stage realtime.SyncStage) {
		if stage == realtime.SyncAfterRegistration {
			close(registered)
			<-release
		}
	})
	connection := newSyncConnectionRecorder(1, 1)
	const cmdID = "cmd-sub-replay01"
	subDone := make(chan error, 1)
	go func() {
		_, subErr := strategy.OnSubscribe(connection, 1, cmdID, testServerID, snapshot.Cursor, nil)
		subDone <- subErr
	}()
	select {
	case <-registered:
	case <-time.After(time.Second):
		t.Fatal("sync.subscribe did not register its connection")
	}
	publishSyncEvent(t, state, publication, "server.second")
	close(release)
	if err := <-subDone; err != nil {
		t.Fatal(err)
	}
	strategy.SetHook(nil)

	batches := connection.Batches()
	if len(batches) != 1 || len(batches[0]) != 3 {
		t.Fatalf("handoff batches = %d frames=%v, want one three-frame batch", len(batches), frameTags(batches))
	}
	if got := frameTags(batches); len(got) != 1 || len(got[0]) != 3 || got[0][0] != "event:sync.replay" || got[0][1] != "ok:sync.subscribe" || got[0][2] != "event:server.second" {
		t.Fatalf("handoff frame order = %v", got)
	}

	var replayFrame realtime.WSFrame
	if err := json.Unmarshal(batches[0][0], &replayFrame); err != nil {
		t.Fatal(err)
	}
	if replayFrame.Meta == nil || replayFrame.Meta.ServerID != testServerID || replayFrame.Meta.Cursor == "" {
		t.Fatalf("sync.replay meta = %+v", replayFrame.Meta)
	}
	if parsed, err := signer.Parse(1, testServerID, replayFrame.Meta.Cursor); err != nil || parsed.Checkpoint.GEID != 1 {
		t.Fatalf("sync.replay cursor = %+v err=%v", parsed, err)
	}
	var replayBody struct {
		CommandID string                     `json:"command_id"`
		Events    []realtime.ReplayEventItem `json:"events"`
	}
	if err := json.Unmarshal(replayFrame.Body, &replayBody); err != nil {
		t.Fatal(err)
	}
	if replayBody.CommandID != cmdID || len(replayBody.Events) != 1 || replayBody.Events[0].Name != "server.first" || replayBody.Events[0].Meta.GEID != "1" || replayBody.Events[0].Meta.Cursor != "" {
		t.Fatalf("replay body = %+v", replayBody)
	}

	var okFrame realtime.WSFrame
	if err := json.Unmarshal(batches[0][1], &okFrame); err != nil {
		t.Fatal(err)
	}
	if okFrame.Op != "ok" || okFrame.ID != cmdID || okFrame.Meta == nil || okFrame.Meta.ServerID != testServerID || okFrame.Meta.GEID != "1" {
		t.Fatalf("sync.subscribe ok = %+v", okFrame)
	}
	if parsed, err := signer.Parse(1, testServerID, okFrame.Meta.Cursor); err != nil || parsed.Checkpoint.GEID != 1 {
		t.Fatalf("sync.subscribe ok cursor = %+v err=%v", parsed, err)
	}

	var liveFrame realtime.WSFrame
	if err := json.Unmarshal(batches[0][2], &liveFrame); err != nil {
		t.Fatal(err)
	}
	if liveFrame.Op != "event" || liveFrame.Name != "server.second" || liveFrame.Meta == nil || liveFrame.Meta.ServerID != testServerID || liveFrame.Meta.GEID != "2" {
		t.Fatalf("live frame = %+v", liveFrame)
	}
	if parsed, err := signer.Parse(1, testServerID, liveFrame.Meta.Cursor); err != nil || parsed.Checkpoint.GEID != 2 {
		t.Fatalf("live event cursor = %+v err=%v", parsed, err)
	}

	strategy.OnUnsubscribe(connection.ControlRef())
	publishSyncEvent(t, state, publication, "server.after_unsubscribe")
	if got := connection.Batches(); len(got) != 1 {
		t.Fatalf("unsubscribed connection received later event: %v", frameTags(got))
	}

	strategy.OnDisconnect(connection.ControlRef())
	publishSyncEvent(t, state, publication, "server.after_disconnect")
	if got := connection.Batches(); len(got) != 1 {
		t.Fatalf("disconnected connection received later event: %v", frameTags(got))
	}
}

func TestEventBusSlowConsumerDoesNotRollbackPublicationOrOtherConnection(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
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
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	slow := newSyncConnectionRecorder(1, 1)
	healthy := newSyncConnectionRecorder(1, 2)
	if _, err := strategy.OnSubscribe(slow, 1, "cmd-sub-slow0001", testServerID, snapshot.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.OnSubscribe(healthy, 1, "cmd-sub-healthy1", testServerID, snapshot.Cursor, nil); err != nil {
		t.Fatal(err)
	}

	slowAfterUnlock := make(chan realtime.PublicationSnapshot, 1)
	slow.SetResyncHook(func(uint64, string, int, string) { slowAfterUnlock <- publication.Capture() })
	slow.SetReject(true)
	result := publishSyncEvent(t, state, publication, "server.live")
	if result.Checkpoint.GEID != 1 || state.Current() != result.Version {
		t.Fatalf("publication rolled back for slow consumer: %+v", result)
	}
	select {
	case capture := <-slowAfterUnlock:
		if capture.HighWater != 1 || capture.Version != result.Version {
			t.Fatalf("slow callback capture = %+v", capture)
		}
	case <-time.After(time.Second):
		t.Fatal("slow callback blocked on publication lock")
	}
	if got := slow.ResyncReasons(); len(got) != 1 || got[0] != "slow_consumer" {
		t.Fatalf("slow resync reasons = %v, want [slow_consumer]", got)
	}
	if got := slow.ResyncEpochs(); len(got) != 1 || got[0] != testEpoch {
		t.Fatalf("slow resync epochs = %v, want [%s]", got, testEpoch)
	}
	if got := frameTags(healthy.Batches()); len(got) != 2 || len(got[1]) != 1 || got[1][0] != "event:server.live" {
		t.Fatalf("healthy delivery = %v", got)
	}

	slowCalls := slow.EnqueueCalls()
	publishSyncEvent(t, state, publication, "server.next")
	if slow.EnqueueCalls() != slowCalls || len(slow.ResyncReasons()) != 1 {
		t.Fatalf("removed slow consumer received more work: calls=%d resyncs=%v", slow.EnqueueCalls(), slow.ResyncReasons())
	}
	if got := frameTags(healthy.Batches()); len(got) != 3 || got[2][0] != "event:server.next" {
		t.Fatalf("healthy second delivery = %v", got)
	}
}

func TestFullSnapshotSyncRejectsReplayBeyondConnectionBudget(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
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
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(fmt.Sprintf(`{"value":%q}`, strings.Repeat("x", 64<<10)))
	for index := 0; index < 20; index++ {
		publishSyncEventData(t, state, publication, fmt.Sprintf("server.large.%d", index), realtime.Scope{Type: "server"}, payload, nil)
	}

	connection := newSyncConnectionRecorder(1, 1)
	sub, err := strategy.OnSubscribe(connection, 1, "cmd-sub-large001", testServerID, snapshot.Cursor, nil)
	if err != nil {
		t.Fatalf("oversized replay returned fatal err = %v, want soft downgrade", err)
	}
	if sub.RequiredReason != "replay_too_large" || connection.SlowCount() != 0 || len(connection.Batches()) != 0 {
		t.Fatalf("oversized replay = sub:%+v slow:%d batches:%v", sub, connection.SlowCount(), frameTags(connection.Batches()))
	}
}

func TestEventBusVisibilityChangePushesSyncRequiredAndSupportsLiveResync(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users:  []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
		Groups: []db.ChannelGroup{{ID: 10, Name: "Private", Visibility: "private", Version: 1}},
		GroupAccess: []db.GroupAccess{{
			ID:            20,
			GroupID:       10,
			PrincipalType: "user",
			UserID:        sql.NullInt64{Int64: 1, Valid: true},
		}},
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
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	connection := newSyncConnectionRecorder(1, 1)
	if _, err := strategy.OnSubscribe(connection, 1, "cmd-sub-vis00001", testServerID, snapshot.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	publishSyncEventData(t, state, publication, "group.updated", realtime.Scope{Type: "group", ID: 10}, []byte(`{"id":"10","name":"Private","position":0,"visibility":"private","version":2,"etag":"\"group:10:2\""}`), nil)
	if !connection.HasQueuedScope(realtime.Scope{Type: "group", ID: 10}) {
		t.Fatal("visible private event was not queued before revoke")
	}

	// Revoke visibility: emit consolidated access.updated, 0 legacy visibility.* ring events,
	// connection receives RequireResync("visibility_changed", streamEpoch).
	loader.projection = &store.StateProjection{
		Users:  []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}},
		Groups: []db.ChannelGroup{{ID: 10, Name: "Private", Visibility: "private", Version: 1}},
	}
	res := publishSyncEventData(t, state, publication, "access.updated", realtime.Scope{Type: "server"}, []byte(`{"scope":{"kind":"group","id":"10"},"version":2}`), []int64{1})
	if len(res.Events) != 1 || res.Events[0].EventType != "access.updated" {
		t.Fatalf("visibility change must emit only access.updated, got %+v", res.Events)
	}
	if reasons := connection.ResyncReasons(); len(reasons) != 1 || reasons[0] != "visibility_changed" {
		t.Fatalf("resync reasons = %v, want [visibility_changed]", reasons)
	}
	if epochs := connection.ResyncEpochs(); len(epochs) != 1 || epochs[0] != testEpoch {
		t.Fatalf("resync epochs = %v, want [%s]", epochs, testEpoch)
	}

	// Client fetches fresh snapshot and performs Live in-place resync with subGen=2.
	freshSnapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshSnapshot.State.Groups) != 0 {
		t.Fatalf("fresh snapshot should omit revoked group, got %+v", freshSnapshot.State.Groups)
	}
	if sub, err := strategy.OnSubscribe(connection, 2, "cmd-sub-vis00002", testServerID, freshSnapshot.Cursor, nil); err != nil || sub.RequiredReason != "" {
		t.Fatalf("in-place resync subscribe(2) = %+v err=%v", sub, err)
	}
}

// TestReplayMaterializesUserDataAtEventVersion keeps a flat user.updated payload
// valid when a later retained event deletes that user. Replay must not rebuild
// the older event from the subscribe-time projection, which would otherwise
// invent a zero-valued user ID after deletion.
func TestReplayMaterializesUserDataAtEventVersion(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{Users: []db.User{
		{ID: 1, Username: "alice", Nickname: "Alice"},
		{ID: 2, Username: "bob", Nickname: "Before delete"},
	}}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := strategy.CaptureSnapshot(1)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publication.Commit(realtime.PublicationRequest{Candidate: candidate, Events: []realtime.StateEventTemplate{{
		EventType: "user.updated", Scope: realtime.Scope{Type: "server"}, Data: []byte(`{"id":"2"}`), SubjectUserID: 2,
	}}}); err != nil {
		t.Fatal(err)
	}
	loader.projection = &store.StateProjection{Users: []db.User{{ID: 1, Username: "alice", Nickname: "Alice"}}}
	candidate, err = state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publication.Commit(realtime.PublicationRequest{Candidate: candidate, Events: []realtime.StateEventTemplate{{
		EventType: "user.deleted", Scope: realtime.Scope{Type: "server"}, Data: []byte(`{"id":"2"}`),
	}}}); err != nil {
		t.Fatal(err)
	}
	connection := newSyncConnectionRecorder(1, 1)
	if sub, err := strategy.OnSubscribe(connection, 1, "cmd-sub-userdel1", testServerID, snapshot.Cursor, nil); err != nil || sub.RequiredReason != "" {
		t.Fatalf("subscribe = %+v err=%v", sub, err)
	}
	batches := connection.Batches()
	if len(batches) != 1 || len(batches[0]) != 2 {
		t.Fatalf("replay batches = %v", frameTags(batches))
	}
	var replayFrame realtime.WSFrame
	if err := json.Unmarshal(batches[0][0], &replayFrame); err != nil {
		t.Fatal(err)
	}
	var replayBody struct {
		CommandID string                     `json:"command_id"`
		Events    []realtime.ReplayEventItem `json:"events"`
	}
	if err := json.Unmarshal(replayFrame.Body, &replayBody); err != nil {
		t.Fatal(err)
	}
	if len(replayBody.Events) != 2 || replayBody.Events[0].Name != "user.updated" || replayBody.Events[1].Name != "user.deleted" {
		t.Fatalf("replay events = %+v", replayBody.Events)
	}
	var updatedUser realtime.SnapshotUserPresence
	if err := json.Unmarshal(replayBody.Events[0].Body, &updatedUser); err != nil {
		t.Fatal(err)
	}
	if updatedUser.ID != "2" || updatedUser.Nickname != "Before delete" {
		t.Fatalf("flat user.updated replay body = %+v", updatedUser)
	}
	var deletedUser struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(replayBody.Events[1].Body, &deletedUser); err != nil {
		t.Fatal(err)
	}
	if deletedUser.ID != "2" {
		t.Fatalf("flat user.deleted replay body = %+v", deletedUser)
	}
}

// TestFlatEntityEventsAndConsolidatedEventContracts verifies Protocol v2 flat
// entity state events (group.*, channel.*, role.*, self.updated) and
// consolidated events (access.updated, rbac.updated, moderation.updated),
// including visible-before tombstone validation on moderation.updated.
func TestFlatEntityEventsAndConsolidatedEventContracts(t *testing.T) {
	loader := &staticProjectionLoader{projection: &store.StateProjection{
		Users: []db.User{
			{ID: 1, AuthSource: store.AuthSourceLocal, Username: "alice", Nickname: "Alice"},
			{ID: 2, AuthSource: store.AuthSourceLocal, Username: "bob", Nickname: "Bob"},
		},
		Groups:   []db.ChannelGroup{{ID: 10, Name: "General", Visibility: "public", Version: 1}},
		Channels: []db.Channel{{ID: 20, GroupID: sql.NullInt64{Int64: 10, Valid: true}, Name: "Lobby", Mode: "voice", Visibility: "public", Capacity: 16, Version: 1}},
		Roles:    []db.Role{{Key: "mod", DisplayName: "Moderator", Rank: 100, Builtin: 0, Immutable: 0, Version: 1}},
	}}
	state, err := realtime.NewStateStoreWithEpoch(context.Background(), loader, testEpoch)
	if err != nil {
		t.Fatal(err)
	}
	visibility := realtime.NewVisibilityResolver()
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), visibility, func() int64 { return 555 })
	if err != nil {
		t.Fatal(err)
	}
	signer, err := realtime.NewCursorSignerWithKey(testServerID, testEpoch, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	eventBus, err := realtime.NewEventBus(signer, visibility)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eventBus.Close)
	strategy, err := realtime.NewFullSnapshotSyncStrategy(publication, signer, visibility, eventBus)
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
	if _, err := strategy.OnSubscribe(aliceConn, 1, "cmd-sub-flat0001", testServerID, snapAlice.Cursor, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := strategy.OnSubscribe(bobConn, 1, "cmd-sub-flat0002", testServerID, snapBob.Cursor, nil); err != nil {
		t.Fatal(err)
	}

	selfBody, err := json.Marshal(realtime.SnapshotSelfFor(1, state.Current()))
	if err != nil {
		t.Fatal(err)
	}
	groupID := "10"
	groupBody, _ := json.Marshal(realtime.SnapshotGroup{ID: "10", Name: "General", Visibility: "public", Version: 1, ETag: `"group:10:1"`})
	channelBody, _ := json.Marshal(realtime.SnapshotChannel{ID: "20", GroupID: &groupID, Name: "Lobby", Mode: "voice", Visibility: "public", Capacity: 16, Version: 1, ETag: `"channel:20:1"`})
	roleBody, _ := json.Marshal(realtime.SnapshotRole{Key: "mod", DisplayName: "Moderator", Rank: 100, Builtin: false, Immutable: false, Version: 1, ETag: `"role:mod:1"`})

	cand, err := state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	_, err = publication.Commit(realtime.PublicationRequest{
		Candidate: cand,
		Events: []realtime.StateEventTemplate{
			{EventType: "group.updated", Scope: realtime.Scope{Type: "group", ID: 10}, Data: groupBody},
			{EventType: "channel.updated", Scope: realtime.Scope{Type: "channel", ID: 20}, Data: channelBody},
			{EventType: "role.updated", Scope: realtime.Scope{Type: "server"}, Data: roleBody},
			{EventType: "self.updated", Scope: realtime.Scope{Type: "server"}, Data: selfBody, DeliveryPolicy: realtime.StateDeliveryUserTargeted, RecipientUserID: 1},
			{EventType: "access.updated", Scope: realtime.Scope{Type: "group", ID: 10}, Data: []byte(`{"scope":{"kind":"group","id":"10"},"version":2}`)},
			{EventType: "rbac.updated", Scope: realtime.Scope{Type: "server"}, Data: []byte(`{"scope":{"kind":"server"},"version":2}`)},
			{EventType: "moderation.updated", Scope: realtime.Scope{Type: "channel", ID: 20}, Data: []byte(`{"scope":{"kind":"channel","id":"20"},"moderation_epoch":1}`), DeliveryPolicy: realtime.StateDeliveryVisibleBefore, VisibleBeforeUserIDs: []int64{1}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Alice receives all 7 events (including user-targeted self.updated and visible-before moderation.updated).
	aliceBatches := aliceConn.Batches()
	if len(aliceBatches) != 2 || len(aliceBatches[1]) != 7 {
		t.Fatalf("alice delivered frames = %v, want 7 events in batch 1", frameTags(aliceBatches))
	}
	wantAlice := []string{
		"event:group.updated",
		"event:channel.updated",
		"event:role.updated",
		"event:self.updated",
		"event:access.updated",
		"event:rbac.updated",
		"event:moderation.updated",
	}
	for i, want := range wantAlice {
		if got := frameTags(aliceBatches)[1][i]; got != want {
			t.Fatalf("alice event[%d] = %q, want %q", i, got, want)
		}
		var frame realtime.WSFrame
		if err := json.Unmarshal(aliceBatches[1][i], &frame); err != nil {
			t.Fatal(err)
		}
		if frame.Op != "event" || frame.ID != "" || frame.Meta == nil || frame.Meta.ServerID != testServerID || frame.Meta.GEID == "" || frame.Meta.Cursor == "" || frame.Meta.Scope == nil {
			t.Fatalf("alice event[%d] envelope = %+v", i, frame)
		}
	}

	// Verify flat group/channel/role/self bodies have no wrapper keys.
	var gotGroup realtime.SnapshotGroup
	var gFrame realtime.WSFrame
	_ = json.Unmarshal(aliceBatches[1][0], &gFrame)
	if err := json.Unmarshal(gFrame.Body, &gotGroup); err != nil || gotGroup.ID != "10" || gotGroup.ETag != `"group:10:1"` {
		t.Fatalf("flat group.updated body = %s (%+v)", string(gFrame.Body), gotGroup)
	}
	var gotSelf realtime.SnapshotSelf
	var sFrame realtime.WSFrame
	_ = json.Unmarshal(aliceBatches[1][3], &sFrame)
	if err := json.Unmarshal(sFrame.Body, &gotSelf); err != nil || gotSelf.UserID != "1" || gotSelf.AuthSource != store.AuthSourceLocal {
		t.Fatalf("flat self.updated body = %s (%+v)", string(sFrame.Body), gotSelf)
	}

	// Bob receives the 5 public events and must NOT receive Alice's self.updated or visible-before moderation.updated.
	bobBatches := bobConn.Batches()
	if len(bobBatches) != 2 || len(bobBatches[1]) != 5 {
		t.Fatalf("bob delivered frames = %v, want 5 events in batch 1", frameTags(bobBatches))
	}

	// Legacy v1 moderation event name with StateDeliveryVisibleBefore must be rejected by the ring.
	candBad, err := state.BuildRuntimeCandidate()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publication.Commit(realtime.PublicationRequest{
		Candidate: candBad,
		Events: []realtime.StateEventTemplate{{
			EventType:            "moderation.mute.removed",
			Scope:                realtime.Scope{Type: "channel", ID: 20},
			Data:                 []byte(`{}`),
			DeliveryPolicy:       realtime.StateDeliveryVisibleBefore,
			VisibleBeforeUserIDs: []int64{1},
		}},
	}); !errors.Is(err, realtime.ErrInvalidStateEvent) {
		t.Fatalf("legacy moderation.mute.removed visible-before err = %v, want ErrInvalidStateEvent", err)
	}
}

type syncConnectionRecorder struct {
	ref realtime.ControlConnectionRef

	mu            sync.Mutex
	batches       [][][]byte
	queuedItems   []realtime.StateQueueItem
	revoked       []realtime.Scope
	enqueueCalls  int
	reject        bool
	slowCount     int
	slowHook      func()
	resyncReasons []string
	resyncEpochs  []string
	resyncHook    func(uint64, string, int, string)
}

func newSyncConnectionRecorder(userID int64, idByte byte) *syncConnectionRecorder {
	var id [16]byte
	id[0] = idByte
	return &syncConnectionRecorder{ref: realtime.ControlConnectionRef{
		ControlConnectionID: id,
		UserID:              userID,
		Generation:          uint64(idByte),
		LoginSessionID:      1,
	}}
}

func (c *syncConnectionRecorder) ControlRef() realtime.ControlConnectionRef {
	return c.ref
}

func (c *syncConnectionRecorder) ApplyStateBatch(revoked []realtime.Scope, items []realtime.StateQueueItem) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.enqueueCalls++
	c.revoked = append(c.revoked, revoked...)
	if len(revoked) != 0 {
		revokedSet := make(map[realtime.Scope]struct{}, len(revoked))
		for _, scope := range revoked {
			revokedSet[scope] = struct{}{}
		}
		kept := c.queuedItems[:0]
		for _, item := range c.queuedItems {
			if item.Policy == realtime.StateDeliveryVisibleAfter {
				if _, remove := revokedSet[item.Scope]; remove {
					continue
				}
			}
			kept = append(kept, item)
		}
		c.queuedItems = kept
	}
	if c.reject {
		return false
	}
	batch := make([][]byte, len(items))
	for index, item := range items {
		batch[index] = append([]byte(nil), item.Frame...)
		copyItem := item
		copyItem.Frame = append([]byte(nil), item.Frame...)
		c.queuedItems = append(c.queuedItems, copyItem)
	}
	c.batches = append(c.batches, batch)
	return true
}

func (c *syncConnectionRecorder) HasQueuedScope(scope realtime.Scope) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range c.queuedItems {
		if item.Policy == realtime.StateDeliveryVisibleAfter && item.Scope == scope {
			return true
		}
	}
	return false
}

func (c *syncConnectionRecorder) SawRevokedScope(scope realtime.Scope) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, revoked := range c.revoked {
		if revoked == scope {
			return true
		}
	}
	return false
}

func (c *syncConnectionRecorder) ClearStateLane() {
	c.mu.Lock()
	c.queuedItems = nil
	c.mu.Unlock()
}

func (c *syncConnectionRecorder) RequireResync(subGen uint64, reason string, jitterMS int, streamEpoch string) {
	c.mu.Lock()
	c.resyncReasons = append(c.resyncReasons, reason)
	c.resyncEpochs = append(c.resyncEpochs, streamEpoch)
	hook := c.resyncHook
	c.mu.Unlock()
	if hook != nil {
		hook(subGen, reason, jitterMS, streamEpoch)
	}
}

func (c *syncConnectionRecorder) SetResyncHook(hook func(uint64, string, int, string)) {
	c.mu.Lock()
	c.resyncHook = hook
	c.mu.Unlock()
}

func (c *syncConnectionRecorder) ResyncReasons() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.resyncReasons...)
}

func (c *syncConnectionRecorder) ResyncEpochs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.resyncEpochs...)
}

func (c *syncConnectionRecorder) DisconnectSlowConsumer() {
	c.mu.Lock()
	c.slowCount++
	hook := c.slowHook
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (c *syncConnectionRecorder) SetReject(reject bool) {
	c.mu.Lock()
	c.reject = reject
	c.mu.Unlock()
}

func (c *syncConnectionRecorder) SetSlowHook(hook func()) {
	c.mu.Lock()
	c.slowHook = hook
	c.mu.Unlock()
}

func (c *syncConnectionRecorder) Batches() [][][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	batches := make([][][]byte, len(c.batches))
	for batchIndex, batch := range c.batches {
		batches[batchIndex] = make([][]byte, len(batch))
		for frameIndex, frame := range batch {
			batches[batchIndex][frameIndex] = append([]byte(nil), frame...)
		}
	}
	return batches
}

func (c *syncConnectionRecorder) EnqueueCalls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.enqueueCalls
}

func (c *syncConnectionRecorder) SlowCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.slowCount
}

func publishSyncEvent(t *testing.T, state *realtime.StateStore, publication *realtime.StatePublication, eventType string) realtime.PublicationResult {
	t.Helper()
	return publishSyncEventData(t, state, publication, eventType, realtime.Scope{Type: "server"}, []byte(`{}`), nil)
}

func publishSyncEventData(t *testing.T, state *realtime.StateStore, publication *realtime.StatePublication, eventType string, scope realtime.Scope, data []byte, visibilityUserIDs []int64) realtime.PublicationResult {
	t.Helper()
	candidate, err := state.BuildPersistentCandidate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	result, err := publication.Commit(realtime.PublicationRequest{
		Candidate:         candidate,
		VisibilityUserIDs: visibilityUserIDs,
		Events: []realtime.StateEventTemplate{{
			EventType: eventType,
			Scope:     scope,
			Data:      data,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func frameTags(batches [][][]byte) [][]string {
	tags := make([][]string, len(batches))
	for batchIndex, batch := range batches {
		for _, frame := range batch {
			var envelope realtime.WSFrame
			if err := json.Unmarshal(frame, &envelope); err != nil {
				tags[batchIndex] = append(tags[batchIndex], "invalid")
				continue
			}
			tags[batchIndex] = append(tags[batchIndex], envelope.Op+":"+envelope.Name)
		}
	}
	return tags
}

var _ realtime.StateSyncConnection = (*syncConnectionRecorder)(nil)
