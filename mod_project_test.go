package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestModProjectCreateApplyRollbackPackage(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "game.exe")
	if err := os.WriteFile(target, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06}, 0o600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()

	// Record fingerprint BEFORE any patching
	original, _ := fileSHA256(target)

	created := app.CreateModProject(target, "My Mod", "1.0.0", "tester", "test mod",
		`[{"offset":"0x1","bytes":"AA","expect":"02"}]`)
	if !created.Success {
		t.Fatalf("create project failed: %s", created.Error)
	}
	if app.LoadModProject(created.Path).TargetSHA256 != original {
		t.Fatal("project did not record target fingerprint")
	}

	applied := app.ApplyModProject(created.Path)
	if !applied.Success {
		t.Fatalf("apply project failed: %s", applied.Error)
	}
	data, _ := os.ReadFile(target)
	if data[1] != 0xAA {
		t.Fatalf("project patch not applied: %x", data)
	}

	// Re-applying to a modified target must fail fingerprint gating
	if app.ApplyModProject(created.Path).Success {
		t.Fatal("apply on changed target should fail fingerprint gate")
	}

	if rollback := app.RollbackModProject(created.Path); !rollback.Success {
		t.Fatalf("project rollback failed: %s", rollback.Error)
	}
	restored, _ := os.ReadFile(target)
	if restored[1] != 0x02 {
		t.Fatalf("rollback did not restore: %x", restored)
	}

	// Re-apply cleanly for packaging
	if !app.ApplyModProject(created.Path).Success {
		t.Fatal("re-apply after rollback failed")
	}
	pkg := filepath.Join(dir, "mymod.zip")
	packaged := app.PackageMod(created.Path, pkg, true)
	if !packaged.Success {
		t.Fatalf("package failed: %s", packaged.Error)
	}
	zr, err := zip.OpenReader(pkg)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	names := []string{}
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	joined := strings.Join(names, ",")
	for _, want := range []string{"project.mplusproj.json", "README.txt", "ops.json"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("package missing %s: %s", want, joined)
		}
	}
}
