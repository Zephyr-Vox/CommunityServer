package store_test

import (
	"context"
	"strings"
	"testing"
)

func TestInstallationProfileUpdateAndProjection(t *testing.T) {
	stores, clock := newTestEnv(t)
	ctx := context.Background()

	inst, err := stores.Installation.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if inst.Name != "ZephyrVox" || inst.Icon.Valid || inst.IconHash.Valid || inst.Version != 1 {
		t.Fatalf("default installation state = %+v", inst)
	}

	clock.set(clock.get() + 1_000)
	updated, err := stores.Installation.UpdateName(ctx, "Zephyr Guild")
	if err != nil {
		t.Fatalf("UpdateName: %v", err)
	}
	if updated.Name != "Zephyr Guild" || updated.Version != 2 || updated.UpdatedAt != clock.get() {
		t.Fatalf("after UpdateName = %+v", updated)
	}

	icon := "1234567890.jpg"
	iconHash := strings.Repeat("a", 64)
	clock.set(clock.get() + 1_000)
	updated, err = stores.Installation.UpdateIcon(ctx, &icon, &iconHash)
	if err != nil {
		t.Fatalf("UpdateIcon set: %v", err)
	}
	if !updated.Icon.Valid || updated.Icon.String != icon || !updated.IconHash.Valid || updated.IconHash.String != iconHash || updated.Version != 3 {
		t.Fatalf("after UpdateIcon set = %+v", updated)
	}

	proj, err := stores.LoadStateProjection(ctx)
	if err != nil {
		t.Fatalf("LoadStateProjection: %v", err)
	}
	if proj.Installation == nil || proj.Installation.Name != "Zephyr Guild" || proj.Installation.Icon.String != icon || proj.Installation.Version != 3 {
		t.Fatalf("projection installation = %+v", proj.Installation)
	}

	// Clearing icon resets both columns to NULL and increments version.
	updated, err = stores.Installation.UpdateIcon(ctx, nil, nil)
	if err != nil {
		t.Fatalf("UpdateIcon clear: %v", err)
	}
	if updated.Icon.Valid || updated.IconHash.Valid || updated.Version != 4 {
		t.Fatalf("after UpdateIcon clear = %+v", updated)
	}

	// Schema CHECK constraints reject empty/overlong names and malformed icon hashes.
	if _, err := stores.Installation.UpdateName(ctx, ""); err == nil {
		t.Fatal("expected error for empty server name")
	}
	if _, err := stores.Installation.UpdateName(ctx, strings.Repeat("a", 65)); err == nil {
		t.Fatal("expected error for >64-char server name")
	}
	badHash := "not-a-sha256"
	if _, err := stores.Installation.UpdateIcon(ctx, &icon, &badHash); err == nil {
		t.Fatal("expected error for invalid icon_hash")
	}
}
