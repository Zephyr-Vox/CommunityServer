package server_test

import (
	"slices"
	"testing"
)

// TestRouteTable pins the complete mounted route table. This guards the
// path-grouping refactor against accidentally dropping or renaming a route,
// including the public metadata endpoint and authenticated synchronization
// endpoints alongside empty-path routes such as PATCH /api/v1/me.
func TestRouteTable(t *testing.T) {
	app := newTestApp(t)
	got := make([]string, 0, 57)
	for _, r := range app.Echo().Router().Routes() {
		got = append(got, r.Method+" "+r.Path)
	}
	slices.Sort(got)

	want := []string{
		"DELETE /api/v1/admin/invites/:id",
		"DELETE /api/v1/channels/:id",
		"DELETE /api/v1/channels/:id/access/:access_id",
		"DELETE /api/v1/groups/:id",
		"DELETE /api/v1/groups/:id/access/:access_id",
		"DELETE /api/v1/me/avatar",
		"DELETE /api/v1/mutes/:id",
		"DELETE /api/v1/rbac/bindings/:id",
		"DELETE /api/v1/rbac/roles/:key",
		"DELETE /api/v1/users/:id",
		"GET /api/v1/admin/invites",
		"GET /api/v1/admin/metrics",
		"GET /api/v1/avatars/:file",
		"GET /api/v1/channels",
		"GET /api/v1/channels/:id",
		"GET /api/v1/channels/:id/access",
		"GET /api/v1/groups",
		"GET /api/v1/groups/:id",
		"GET /api/v1/groups/:id/access",
		"GET /api/v1/me",
		"GET /api/v1/metadata",
		"GET /api/v1/mutes",
		"GET /api/v1/rbac/bindings",
		"GET /api/v1/rbac/config",
		"GET /api/v1/rbac/roles",
		"GET /api/v1/state/snapshot",
		"GET /api/v1/users",
		"GET /api/v1/users/:id",
		"GET /api/v1/ws",
		"PATCH /api/v1/channels/:id",
		"PATCH /api/v1/groups/:id",
		"PATCH /api/v1/me",
		"PATCH /api/v1/mutes/:id",
		"PATCH /api/v1/rbac/roles/:key",
		"PATCH /api/v1/users/:id",
		"POST /api/v1/admin/activate/local",
		"POST /api/v1/admin/activate/zephyrpass",
		"POST /api/v1/admin/invites",
		"POST /api/v1/auth/local/login",
		"POST /api/v1/auth/local/register",
		"POST /api/v1/auth/logout",
		"POST /api/v1/auth/refresh",
		"POST /api/v1/auth/zephyrpass/login",
		"POST /api/v1/channels",
		"POST /api/v1/channels/:id/access",
		"POST /api/v1/groups",
		"POST /api/v1/groups/:id/access",
		"POST /api/v1/me/avatar",
		"POST /api/v1/me/password",
		"POST /api/v1/me/profile/sync",
		"POST /api/v1/mutes",
		"POST /api/v1/owner/transfer",
		"POST /api/v1/rbac/bindings",
		"POST /api/v1/rbac/config/reset",
		"POST /api/v1/rbac/roles",
		"PUT /api/v1/rbac/config",
		"POST /api/v1/users/:id/ban",
		"POST /api/v1/users/:id/kick",
		"POST /api/v1/users/:id/password",
		"POST /api/v1/users/:id/unban",
	}
	slices.Sort(want)

	if !slices.Equal(got, want) {
		t.Fatalf("route table mismatch\n got: %v\nwant: %v", got, want)
	}
}
