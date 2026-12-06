package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecentTargetsLifecycle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODERPLUS_CONFIG_DIR", dir)

	target := filepath.Join(dir, "sample.exe")
	if err := os.WriteFile(target, []byte("MZ fake payload for recent-list bookkeeping"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	app := NewApp()
	entry := app.RememberTarget(target)
	if entry == nil {
		t.Fatal("RememberTarget returned nil for an existing file")
	}
	if entry.Name != "sample.exe" || entry.Size == 0 || len(entry.SHA256) != 64 {
		t.Fatalf("unexpected recent entry: %+v", entry)
	}

	entries := app.RecentTargets()
	if len(entries) != 1 || entries[0].Path != target || !entries[0].Exists {
		t.Fatalf("unexpected recent list: %+v", entries)
	}

	// Re-remembering the same path must not duplicate the entry.
	app.RememberTarget(target)
	if entries = app.RecentTargets(); len(entries) != 1 {
		t.Fatalf("duplicate recent entries: %+v", entries)
	}

	if !app.ForgetRecentTargets() {
		t.Fatal("ForgetRecentTargets returned false")
	}
	if entries = app.RecentTargets(); len(entries) != 0 {
		t.Fatalf("recent list not cleared: %+v", entries)
	}
}

func TestRecentTargetsMissingFileMarkedGone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODERPLUS_CONFIG_DIR", dir)

	target := filepath.Join(dir, "vanishing.exe")
	if err := os.WriteFile(target, []byte("MZ"), 0o600); err != nil {
		t.Fatalf("write sample: %v", err)
	}
	app := NewApp()
	app.RememberTarget(target)
	if err := os.Remove(target); err != nil {
		t.Fatalf("remove sample: %v", err)
	}

	entries := app.RecentTargets()
	if len(entries) != 1 || entries[0].Exists {
		t.Fatalf("missing target should be marked gone: %+v", entries)
	}
}

func TestOverviewShape(t *testing.T) {
	t.Setenv("MODERPLUS_CONFIG_DIR", t.TempDir())

	app := NewApp()
	overview := app.Overview()
	if overview == nil {
		t.Fatal("Overview returned nil")
	}
	if overview.Version != AppVersion {
		t.Fatalf("version = %q, want %q", overview.Version, AppVersion)
	}
	if overview.ToolCount < 60 {
		t.Fatalf("tool count = %d, expected the full catalogue", overview.ToolCount)
	}
	if overview.PresetCount != len(presets) {
		t.Fatalf("preset count = %d, want %d", overview.PresetCount, len(presets))
	}
	if overview.MCP == nil || overview.MCP.Endpoint == "" {
		t.Fatalf("overview is missing MCP status: %+v", overview.MCP)
	}
	if len(app.ListMCPTools()) != overview.ToolCount {
		t.Fatal("tool catalogue and overview disagree")
	}
}
