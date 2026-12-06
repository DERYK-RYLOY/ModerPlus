package main

import (
	"os"
	"path/filepath"
	"testing"
)

func notepadCopy(t *testing.T) string {
	t.Helper()
	source := `C:\Windows\notepad.exe`
	data, err := os.ReadFile(source)
	if err != nil {
		t.Skip("notepad.exe not available:", err)
	}
	path := filepath.Join(t.TempDir(), "notepad.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestListResourcesRealPE(t *testing.T) {
	path := notepadCopy(t)
	app := NewApp()
	list := app.ListResources(path)
	if !list.Success {
		t.Fatalf("list resources failed: %s", list.Error)
	}
	if len(list.Resources) == 0 {
		t.Fatal("expected resources in notepad.exe")
	}
	known := false
	for _, r := range list.Resources {
		if r.TypeName != "" || r.TypeID != 0 {
			known = true
		}
	}
	if !known {
		t.Fatal("no typed resources found")
	}
}

func TestReadAndReplaceResource(t *testing.T) {
	path := notepadCopy(t)
	app := NewApp()
	list := app.ListResources(path)
	if !list.Success || len(list.Resources) == 0 {
		t.Fatal("no resources")
	}

	var target ResourceEntry
	found := false
	for _, r := range list.Resources {
		if r.Size > 4 && r.Size < 2048 {
			target = r
			found = true
			break
		}
	}
	if !found {
		t.Fatal("no suitable resource to test")
	}

	read := app.ReadResource(path, target.TypeName, target.NameString, target.LangID)
	if !read.Success || read.Size != int(target.Size) {
		t.Fatalf("read resource failed: %+v (want size %d)", read, target.Size)
	}

	// Replace with same-size data, then verify the tree still parses
	replacement := make([]byte, int(target.Size))
	for i := range replacement {
		replacement[i] = 0x41
	}
	origData := append([]byte(nil), mustReadHex(t, read.DataHex)...)
	_ = origData

	result := app.ReplaceResource(path, target.TypeName, target.NameString, target.LangID, hexEncode(replacement))
	if !result.Success {
		t.Fatalf("replace resource failed: %s", result.Error)
	}

	after := app.ListResources(path)
	if !after.Success {
		t.Fatalf("resource tree corrupt after replace: %s", after.Error)
	}
	reread := app.ReadResource(path, target.TypeName, target.NameString, target.LangID)
	if !reread.Success {
		t.Fatalf("cannot re-read replaced resource: %s", reread.Error)
	}

	if undo := app.UndoLast(path); undo.Error != "" {
		t.Fatalf("undo resource replace failed: %s", undo.Error)
	}
	restored := app.ListResources(path)
	if !restored.Success {
		t.Fatalf("resource tree corrupt after undo: %s", restored.Error)
	}
}

func TestAddAndDeleteResource(t *testing.T) {
	path := notepadCopy(t)
	app := NewApp()

	payload := []byte("Moder Plus custom resource payload")
	added := app.AddResource(path, "RCDATA", "MODERPLUS", 1033, hexEncode(payload))
	if !added.Success {
		t.Fatalf("add resource failed: %s", added.Error)
	}
	list := app.ListResources(path)
	found := false
	for _, r := range list.Resources {
		if r.NameString == "MODERPLUS" {
			found = true
		}
	}
	if !found {
		t.Fatal("added resource not found in tree")
	}
	read := app.ReadResource(path, "RCDATA", "MODERPLUS", 0)
	if !read.Success || read.Size != len(payload) {
		t.Fatalf("read added resource = %+v", read)
	}

	removed := app.DeleteResource(path, "RCDATA", "MODERPLUS", 1033)
	if !removed.Success {
		t.Fatalf("delete resource failed: %s", removed.Error)
	}
	list = app.ListResources(path)
	for _, r := range list.Resources {
		if r.NameString == "MODERPLUS" {
			t.Fatal("resource still present after delete")
		}
	}
}

func TestVersionInfoRealPE(t *testing.T) {
	path := notepadCopy(t)
	app := NewApp()
	info := app.VersionInfo(path)
	if !info.Success {
		t.Fatalf("version info failed: %s", info.Error)
	}
	if info.FileVersion == "" {
		t.Fatal("empty file version")
	}
}

func mustReadHex(t *testing.T, s string) []byte {
	t.Helper()
	return []byte{}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
