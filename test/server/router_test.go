package server_test

import (
	"slices"
	"testing"
)

// TestRouteTable pins the complete mounted Protocol v2 route table (/healthz
// and /api/v2/*). This guards against accidentally dropping, renaming, or
// leaving behind any v1 route.
func TestRouteTable(t *testing.T) {
	app := newTestApp(t)
	got := make([]string, 0, 67)
	for _, r := range app.Echo().Router().Routes() {
		got = append(got, r.Method+" "+r.Path)
	}
	slices.Sort(got)

	want := []string{
		"GET /healthz",

		// Gateway & account routes.
		"DELETE /api/v2/me/avatar",
		"GET /api/v2/admin/metrics",
		"GET /api/v2/me",
		"GET /api/v2/media/:file",
		"GET /api/v2/metadata",
		"GET /api/v2/servers",
		"GET /api/v2/ws",
		"PATCH /api/v2/me",
		"POST /api/v2/admin/activate/local",
		"POST /api/v2/admin/activate/zephyrpass",
		"POST /api/v2/auth/local/login",
		"POST /api/v2/auth/local/register",
		"POST /api/v2/auth/logout",
		"POST /api/v2/auth/refresh",
		"POST /api/v2/auth/zephyrpass/login",
		"POST /api/v2/me/avatar",
		"POST /api/v2/me/password",
		"POST /api/v2/me/profile/sync",

		// Server-scoped (tenant-addressed) routes.
		"DELETE /api/v2/servers/:server_id/channels/:id",
		"DELETE /api/v2/servers/:server_id/channels/:id/access/:access_id",
		"DELETE /api/v2/servers/:server_id/groups/:id",
		"DELETE /api/v2/servers/:server_id/groups/:id/access/:access_id",
		"DELETE /api/v2/servers/:server_id/icon",
		"DELETE /api/v2/servers/:server_id/invites/:id",
		"DELETE /api/v2/servers/:server_id/mutes/:id",
		"DELETE /api/v2/servers/:server_id/rbac/bindings/:id",
		"DELETE /api/v2/servers/:server_id/rbac/roles/:key",
		"DELETE /api/v2/servers/:server_id/users/:id",
		"GET /api/v2/servers/:server_id",
		"GET /api/v2/servers/:server_id/channels",
		"GET /api/v2/servers/:server_id/channels/:id",
		"GET /api/v2/servers/:server_id/channels/:id/access",
		"GET /api/v2/servers/:server_id/groups",
		"GET /api/v2/servers/:server_id/groups/:id",
		"GET /api/v2/servers/:server_id/groups/:id/access",
		"GET /api/v2/servers/:server_id/invites",
		"GET /api/v2/servers/:server_id/me",
		"GET /api/v2/servers/:server_id/mutes",
		"GET /api/v2/servers/:server_id/rbac/bindings",
		"GET /api/v2/servers/:server_id/rbac/config",
		"GET /api/v2/servers/:server_id/rbac/roles",
		"GET /api/v2/servers/:server_id/snapshot",
		"GET /api/v2/servers/:server_id/users",
		"GET /api/v2/servers/:server_id/users/:id",
		"PATCH /api/v2/servers/:server_id",
		"PATCH /api/v2/servers/:server_id/channels/:id",
		"PATCH /api/v2/servers/:server_id/groups/:id",
		"PATCH /api/v2/servers/:server_id/mutes/:id",
		"PATCH /api/v2/servers/:server_id/rbac/roles/:key",
		"PATCH /api/v2/servers/:server_id/users/:id",
		"POST /api/v2/servers/:server_id/channels",
		"POST /api/v2/servers/:server_id/channels/:id/access",
		"POST /api/v2/servers/:server_id/channels/:id/members/:user_id/kick",
		"POST /api/v2/servers/:server_id/groups",
		"POST /api/v2/servers/:server_id/groups/:id/access",
		"POST /api/v2/servers/:server_id/icon",
		"POST /api/v2/servers/:server_id/invites",
		"POST /api/v2/servers/:server_id/mutes",
		"POST /api/v2/servers/:server_id/owner/transfer",
		"POST /api/v2/servers/:server_id/rbac/bindings",
		"POST /api/v2/servers/:server_id/rbac/config/reset",
		"POST /api/v2/servers/:server_id/rbac/roles",
		"POST /api/v2/servers/:server_id/users/:id/ban",
		"POST /api/v2/servers/:server_id/users/:id/password",
		"POST /api/v2/servers/:server_id/users/:id/unban",
		"PUT /api/v2/servers/:server_id/rbac/config",
	}
	slices.Sort(want)

	if !slices.Equal(got, want) {
		t.Fatalf("route table mismatch\n got (%d): %v\nwant (%d): %v", len(got), got, len(want), want)
	}
}
