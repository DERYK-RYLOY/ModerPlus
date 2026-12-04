package main

import (
	"path/filepath"
	"testing"
)

func TestApplyAdvancedUnlockPeakclip(t *testing.T) {
	app := NewApp()
	// Dry-run against a non-existent temp target; result is intentionally discarded.
	target := filepath.Join(t.TempDir(), "VideoEditor.exe")
	_ = app.ApplyAdvancedUnlock(target, "no-ads", false)
}
