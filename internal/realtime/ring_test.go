package realtime

import (
	"slices"
	"testing"
)

func TestCloneStateEventsDeepCopiesServerRoleKeys(t *testing.T) {
	original := []StateEvent{{
		GEID:          1,
		EventType:     "user.updated",
		Scope:         Scope{Type: "server"},
		SubjectUserID: 42,
		subjectState: &eventSubjectState{
			user:           User{ID: 42, Username: "alice", Nickname: "Alice"},
			presence:       Presence{Status: "online"},
			serverRoleKeys: []string{"admin", "member"},
		},
	}}

	cloned := cloneStateEvents(original)
	if !slices.Equal(cloned[0].subjectState.serverRoleKeys, []string{"admin", "member"}) {
		t.Fatalf("cloned serverRoleKeys = %v, want [admin member]", cloned[0].subjectState.serverRoleKeys)
	}
	cloned[0].subjectState.serverRoleKeys[0] = "tampered"
	if !slices.Equal(original[0].subjectState.serverRoleKeys, []string{"admin", "member"}) {
		t.Fatalf("mutating clone aliased original serverRoleKeys: %v", original[0].subjectState.serverRoleKeys)
	}
}

func TestStateEventRetainedSizeAccountsForServerRoleKeys(t *testing.T) {
	withoutRoles := StateEvent{
		subjectState: &eventSubjectState{
			user:     User{ID: 42, Username: "alice", Nickname: "Alice"},
			presence: Presence{Status: "online"},
		},
	}
	withRoles := StateEvent{
		subjectState: &eventSubjectState{
			user:           User{ID: 42, Username: "alice", Nickname: "Alice"},
			presence:       Presence{Status: "online"},
			serverRoleKeys: []string{"owner", "custom_moderator"},
		},
	}
	expectedDelta := 2*16 + len("owner") + len("custom_moderator")
	if got := withRoles.retainedSize() - withoutRoles.retainedSize(); got != expectedDelta {
		t.Fatalf("retainedSize delta = %d, want %d", got, expectedDelta)
	}
}
