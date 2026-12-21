package store_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"zephyr.vox/server/ce/internal/rbac/control"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// TestControlBindingsRespectPrivateScopeVisibility verifies that non-owner
// role.manage holders cannot list, create, or delete bindings on private groups
// or channels they cannot see.
func TestControlBindingsRespectPrivateScopeVisibility(t *testing.T) {
	stores, _ := newTestEnv(t)
	ctx := context.Background()
	owner := mustCreateUser(t, stores, "owner")
	admin := mustCreateUser(t, stores, "admin")
	member := mustCreateUser(t, stores, "member")
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stores.WithTx(tx).ActivateFirstOwner(ctx, owner.ID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, admin.ID, "admin", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, member.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	privateGroup, err := stores.Channels.CreateGroup(ctx, "Secret Group", 1, "private")
	if err != nil {
		t.Fatal(err)
	}
	privateChannel, err := stores.Channels.Create(ctx, store.ChannelInput{
		GroupID: &privateGroup.ID, Name: "Secret Voice", Mode: "voice", Visibility: "private", Capacity: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc := newControlService(t, stores)

	// Owner creates a channel-scoped binding on the private channel.
	binding, created, _, err := svc.CreateBinding(ctx, owner.ID, control.BindingInput{
		UserID: member.ID, RoleKey: "member", ScopeType: "channel", ScopeID: &privateChannel.ID,
	})
	if err != nil || !created {
		t.Fatalf("owner CreateBinding on private channel = (%+v, %t, %v)", binding, created, err)
	}

	// Non-owner admin without ACL visibility must not see the private binding.
	listed, _, _, err := svc.ListBindings(ctx, admin.ID, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range listed {
		if b.ID == binding.ID {
			t.Fatalf("admin ListBindings leaked invisible private-channel binding %d", binding.ID)
		}
	}

	// Non-owner admin must get store.ErrNotFound when creating or deleting bindings
	// on invisible private scopes.
	if _, _, _, err := svc.CreateBinding(ctx, admin.ID, control.BindingInput{
		UserID: member.ID, RoleKey: "member", ScopeType: "group", ScopeID: &privateGroup.ID,
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin CreateBinding on invisible private group = %v, want store.ErrNotFound", err)
	}
	if _, err := svc.DeleteBinding(ctx, admin.ID, binding.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("admin DeleteBinding on invisible private channel = %v, want store.ErrNotFound", err)
	}
}

// TestControlConcurrentReplayReturnsStoredResultInsteadOf500 verifies that
// concurrent durable HTTP retries hitting inside-sequencer Lookup return the
// stored Replay instead of failing type assertions with ErrRealtimeUnavailable.
func TestControlConcurrentReplayReturnsStoredResultInsteadOf500(t *testing.T) {
	stores, _ := newTestEnv(t)
	ctx := context.Background()
	owner := mustCreateUser(t, stores, "owner")
	member := mustCreateUser(t, stores, "member")
	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stores.WithTx(tx).ActivateFirstOwner(ctx, owner.ID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, member.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	state, err := realtime.NewStateStore(ctx, stores)
	if err != nil {
		t.Fatal(err)
	}
	publication, err := realtime.NewStatePublication(state, realtime.NewStateRing(), realtime.NewVisibilityResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, stores.IDGenerator(), func(err error) {
		t.Errorf("unexpected sequencer failure: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sequencer.Close(context.Background()) })

	signer, err := realtime.NewRequestIdentitySigner([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	durable, err := realtime.NewDurableIdempotency(stores, signer)
	if err != nil {
		t.Fatal(err)
	}
	svc := control.NewService(stores, noOpPrincipalMutations{})
	svc.SetStateCommandRuntime(state, sequencer)
	svc.SetDurableIdempotency(durable)

	// 1. CreateRole concurrent replay
	roleIdentity, err := realtime.NewHTTPCommandIdentity(owner.ID, http.MethodPost, "/api/v2/servers/:server_id/rbac/roles", nil, nil, map[string]any{"key": "mod"})
	if err != nil {
		t.Fatal(err)
	}
	roleCmd, err := realtime.NewHTTPMutationCommand(roleIdentity, "rbac-create-role-key-01")
	if err != nil {
		t.Fatal(err)
	}
	roleCtx := realtime.WithHTTPMutationCommand(ctx, roleCmd)
	if _, _, err := svc.CreateRole(roleCtx, owner.ID, "mod", "Moderator", 200); err != nil {
		t.Fatal(err)
	}
	if _, stateCmd, err := svc.CreateRole(roleCtx, owner.ID, "mod", "Moderator", 200); err != nil || stateCmd.Replay == nil || stateCmd.Replay.Status != http.StatusCreated {
		t.Fatalf("CreateRole replay = (state=%+v, err=%v), want 201 replay", stateCmd, err)
	}

	// 2. DeleteBinding concurrent replay after row deletion
	binding, _, _, err := svc.CreateBinding(ctx, owner.ID, control.BindingInput{UserID: member.ID, RoleKey: "mod", ScopeType: "server"})
	if err != nil {
		t.Fatal(err)
	}
	delIdentity, err := realtime.NewHTTPCommandIdentity(owner.ID, http.MethodDelete, "/api/v2/servers/:server_id/rbac/bindings/:id", nil, nil, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	delCmd, err := realtime.NewHTTPMutationCommand(delIdentity, "rbac-delete-bind-key-01")
	if err != nil {
		t.Fatal(err)
	}
	delCtx := realtime.WithHTTPMutationCommand(ctx, delCmd)
	if _, err := svc.DeleteBinding(delCtx, owner.ID, binding.ID); err != nil {
		t.Fatal(err)
	}
	if stateCmd, err := svc.DeleteBinding(delCtx, owner.ID, binding.ID); err != nil || stateCmd.Replay == nil || stateCmd.Replay.Status != http.StatusNoContent {
		t.Fatalf("DeleteBinding replay after delete = (state=%+v, err=%v), want 204 replay", stateCmd, err)
	}
}

// TestOwnerCanRenameOwnerRoleAndMembersSeeServerRoleKeys verifies that:
// 1. The current owner can update the display name of the immutable `owner` role
//    while rank updates and non-owner edits remain rejected.
// 2. Snapshot projections and live role-binding/ownership-transfer events expose
//    `server_role_keys` on every user entry so regular members see higher-rank
//    role tags without requiring `user.read`.
func TestOwnerCanRenameOwnerRoleAndMembersSeeServerRoleKeys(t *testing.T) {
	stores, _ := newTestEnv(t)
	ctx := context.Background()
	owner := mustCreateUser(t, stores, "owner")
	admin := mustCreateUser(t, stores, "admin")
	member := mustCreateUser(t, stores, "member")

	tx, err := stores.BeginTx(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stores.WithTx(tx).ActivateFirstOwner(ctx, owner.ID); err != nil {
		_ = tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, admin.ID, "admin", "server", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := stores.Roles.InsertBinding(ctx, member.ID, "member", "server", nil, nil); err != nil {
		t.Fatal(err)
	}

	state, err := realtime.NewStateStore(ctx, stores)
	if err != nil {
		t.Fatal(err)
	}
	ring := realtime.NewStateRing()
	publication, err := realtime.NewStatePublication(state, ring, realtime.NewVisibilityResolver(), nil)
	if err != nil {
		t.Fatal(err)
	}
	sequencer, err := realtime.NewPostCommitSequencer(publication, stores.IDGenerator(), func(err error) {
		t.Errorf("unexpected sequencer failure: %v", err)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sequencer.Close(context.Background()) })

	svc := control.NewService(stores, noOpPrincipalMutations{})
	svc.SetStateCommandRuntime(state, sequencer)

	// 1. Owner can rename the `owner` role display name.
	newName := "Founder"
	updated, _, err := svc.UpdateRole(ctx, owner.ID, "owner", "", &newName, nil)
	if err != nil {
		t.Fatalf("owner UpdateRole(owner display_name) = %v, want nil", err)
	}
	if updated.DisplayName != newName || updated.Rank != 1_000_000 {
		t.Fatalf("updated owner role = %+v, want display_name=%q rank=1000000", updated, newName)
	}

	// Owner still cannot modify `owner` rank, and admin cannot rename `owner`.
	newRank := int64(999_999)
	if _, _, err := svc.UpdateRole(ctx, owner.ID, "owner", "", nil, &newRank); !errors.Is(err, control.ErrImmutableRole) {
		t.Fatalf("owner UpdateRole(owner rank) = %v, want ErrImmutableRole", err)
	}
	otherName := "Hijacked"
	if _, _, err := svc.UpdateRole(ctx, admin.ID, "owner", "", &otherName, nil); !errors.Is(err, control.ErrImmutableRole) {
		t.Fatalf("admin UpdateRole(owner display_name) = %v, want ErrImmutableRole", err)
	}

	// 2. Regular member's snapshot user projection includes `server_role_keys` for higher-rank users.
	ver := state.Current()
	ownerProjection := realtime.SnapshotUserPresenceFor(member.ID, owner.ID, ver)
	if !slices.Equal(ownerProjection.ServerRoleKeys, []string{"owner"}) {
		t.Fatalf("member view of owner ServerRoleKeys = %v, want [owner]", ownerProjection.ServerRoleKeys)
	}
	adminProjection := realtime.SnapshotUserPresenceFor(member.ID, admin.ID, ver)
	if !slices.Equal(adminProjection.ServerRoleKeys, []string{"admin"}) {
		t.Fatalf("member view of admin ServerRoleKeys = %v, want [admin]", adminProjection.ServerRoleKeys)
	}

	// 3. Assigning a server-scoped role emits a `user.updated` event so all members update role tags live.
	beforeGEID := ring.HighWater()
	if _, _, _, err := svc.CreateBinding(ctx, owner.ID, control.BindingInput{
		UserID: member.ID, RoleKey: "admin", ScopeType: "server",
	}); err != nil {
		t.Fatalf("CreateBinding(member->admin) = %v", err)
	}
	events, ok := ring.EventsAfter(beforeGEID)
	if !ok {
		t.Fatalf("ring.EventsAfter(%d) returned ok=false", beforeGEID)
	}
	sawUserUpdated := false
	for _, ev := range events {
		if ev.EventType == "user.updated" && ev.SubjectUserID == member.ID {
			sawUserUpdated = true
			break
		}
	}
	if !sawUserUpdated {
		t.Fatalf("expected user.updated event for member %d after server binding change; got %+v", member.ID, events)
	}
	memberProjection := realtime.SnapshotUserPresenceFor(owner.ID, member.ID, state.Current())
	if !slices.Equal(memberProjection.ServerRoleKeys, []string{"admin", "member"}) {
		t.Fatalf("updated member ServerRoleKeys = %v, want [admin member]", memberProjection.ServerRoleKeys)
	}
}
