package auth_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"zephyr.vox/server/ce/internal/auth"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// TestLogoutImmediatelyRevokesLoggedOutDeviceAccessTokenWithoutAffectingOtherDevices
// proves that single-device Logout immediately invalidates that device's HTTP
// access token via PrincipalCache's cached session set while keeping the user's
// other devices authenticated.
func TestLogoutImmediatelyRevokesLoggedOutDeviceAccessTokenWithoutAffectingOtherDevices(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	_ = e.createUser(t, "alice", "secret123", "member")

	dev1, err := e.svc.Login(ctx, "alice", "secret123", "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	dev2, err := e.svc.Login(ctx, "alice", "secret123", "dev-2")
	if err != nil {
		t.Fatal(err)
	}
	app := newProtectedEcho(e)

	if rec := getWithToken(t, app, dev1.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("dev-1 before logout = %d, want 200", rec.Code)
	}
	if rec := getWithToken(t, app, dev2.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("dev-2 before logout = %d, want 200", rec.Code)
	}

	if err := e.svc.Logout(ctx, dev1.RefreshToken); err != nil {
		t.Fatalf("Logout(dev-1) = %v", err)
	}

	if rec := getWithToken(t, app, dev1.AccessToken); rec.Code != http.StatusUnauthorized {
		t.Fatalf("dev-1 access token after logout = %d, want 401", rec.Code)
	}
	if rec := getWithToken(t, app, dev2.AccessToken); rec.Code != http.StatusOK {
		t.Fatalf("dev-2 access token after dev-1 logout = %d, want 200", rec.Code)
	}
}

// TestDeleteUserEmitsCascadeModerationUpdated proves that deleting a user who
// has active persisted mutes emits the Protocol v2 consolidated
// moderation.updated event alongside user.deleted and increments ModerationEpoch.
func TestDeleteUserEmitsCascadeModerationUpdated(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.createUser(t, "admin", "secret123", "admin")
	target := e.createUser(t, "target", "secret123", "member")
	if _, err := e.stores.Mutes.Create(ctx, store.MuteInput{
		ScopeType: "server",
		UserID:    target.ID,
		Kind:      "voice",
	}); err != nil {
		t.Fatal(err)
	}

	state, err := realtime.NewStateStore(ctx, e.stores)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, e.stores.IDGenerator(), func(err error) {
		t.Errorf("sequencer fatal: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sequencer.Close(context.Background()) })

	gate := realtime.NewMutationGate()
	runtime, err := auth.NewStateMutationRuntime(e.stores, e.principals, state, sequencer, gate)
	if err != nil {
		t.Fatal(err)
	}
	users := newUserService(t, e)
	users.SetStateCommandRuntime(runtime)

	if err := users.Delete(ctx, admin.ID, target.ID); err != nil {
		t.Fatalf("Delete = %v", err)
	}

	if state.Current().ModerationEpoch() != 1 {
		t.Fatalf("ModerationEpoch after DeleteUser with mute = %d, want 1", state.Current().ModerationEpoch())
	}
	var sawDeleted, sawModerationUpdated bool
	for _, event := range publication.Capture().Events {
		switch event.EventType {
		case "user.deleted":
			var body struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(event.Data, &body); err != nil || body.ID != strconv.FormatInt(target.ID, 10) {
				t.Fatalf("user.deleted body = %s, err = %v", string(event.Data), err)
			}
			sawDeleted = true
		case "moderation.updated":
			var body struct {
				Scope           realtime.ScopeDTO `json:"scope"`
				ModerationEpoch uint64            `json:"moderation_epoch"`
			}
			if err := json.Unmarshal(event.Data, &body); err != nil || body.Scope.Kind != "server" || body.ModerationEpoch != 1 {
				t.Fatalf("moderation.updated body = %s, err = %v", string(event.Data), err)
			}
			sawModerationUpdated = true
		}
	}
	if !sawDeleted || !sawModerationUpdated {
		t.Fatalf("events after DeleteUser: sawDeleted=%v sawModerationUpdated=%v", sawDeleted, sawModerationUpdated)
	}
}
