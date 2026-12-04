package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDisassembler(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.bin")
	data := make([]byte, 128)
	copy(data[0x20:], []byte{0x48, 0x8B, 0x05, 0x10, 0x00, 0x00, 0x00, 0x90, 0xC3})
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x40)
	binary.LittleEndian.PutUint16(data[0x58:0x5a], 0x20b) // PE32+ -> 64-bit decoder
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	result := NewApp().Disassemble(path, "0x20", 3)
	if !result.Success || len(result.Instructions) != 3 {
		t.Fatalf("disassembly = %+v", result)
	}
	if result.Instructions[0].Length != 7 || result.Instructions[0].Mnemonic != "mov" {
		t.Fatalf("first instruction = %+v", result.Instructions[0])
	}
	if result.Instructions[1].Mnemonic != "nop" || result.Instructions[2].Mnemonic != "ret" {
		t.Fatalf("instructions = %+v", result.Instructions)
	}
}

func TestDataDirectories(t *testing.T) {
	data := syntheticPE(0x10b, 0x1000, 0x400000)
	opt := 0x80 + 24
	binary.LittleEndian.PutUint32(data[opt+92:opt+96], 16)
	binary.LittleEndian.PutUint32(data[opt+96:opt+100], 0x1000)

	path := filepath.Join(t.TempDir(), "dirs.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	result := NewApp().DataDirectories(path)
	if !result.Success || len(result.Directories) != 16 {
		t.Fatalf("directories = %+v", result)
	}
	if result.Directories[0].Name != "export" || result.Directories[0].RVA != 0x1000 {
		t.Fatalf("export directory = %+v", result.Directories[0])
	}
}

func TestCodeCaves(t *testing.T) {
	path := peWithSection(t)
	data, _ := os.ReadFile(path)
	for i := 0x350; i < 0x390; i++ {
		data[i] = 0
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	result := NewApp().FindCodeCaves(path, 32)
	if !result.Success || result.Count == 0 {
		t.Fatalf("code caves = %+v", result)
	}
	found := false
	for _, cave := range result.Caves {
		start := int64(0)
		fmt.Sscanf(cave.FileOffset, "0x%x", &start)
		if start <= 0x350 && start+int64(cave.Size) > 0x390 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected cave at 0x350, got %+v", result.Caves)
	}
}

func TestHistoryUndoAndProjects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.bin")
	original := []byte{0x01, 0x02, 0x03, 0x04}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	app := NewApp()
	if !app.ApplyPatch(path, "0x0", "AA").Success {
		t.Fatal("first patch failed")
	}
	if !app.ApplyPatch(path, "0x1", "BB").Success {
		t.Fatal("second patch failed")
	}

	history := app.PatchHistory(path)
	if !history.Success || len(history.Entries) != 2 {
		t.Fatalf("history = %+v", history)
	}

	if err := app.UndoLast(path); err.Error != "" {
		t.Fatal("undo failed:", err.Error)
	}
	undone, _ := os.ReadFile(path)
	if undone[0] != 0xAA || undone[1] != 0x02 {
		t.Fatalf("undo result = %x", undone)
	}

	project := app.SavePatchProject(path, "unit-test-project", `[{"offset":"0x0","bytes":"FF"}]`)
	if !project.Success {
		t.Fatalf("project save = %+v", project)
	}
	if _, err := os.Stat(project.Path); err != nil {
		t.Fatal("project file missing:", err)
	}
	found := false
	for _, name := range app.ListPatchProjects() {
		if strings.Contains(name, "unit-test-project") {
			found = true
		}
	}
	if !found {
		t.Fatal("saved project not listed")
	}

	if err := app.Rollback(path); err.Error != "" {
		t.Fatal("rollback failed:", err.Error)
	}
	restored, _ := os.ReadFile(path)
	if string(restored) != string(original) {
		t.Fatalf("rollback result = %x", restored)
	}
}

func TestRVAPatching(t *testing.T) {
	path := peWithSection(t)
	app := NewApp()
	if !app.ApplyPatchRVA(path, "0x1010", "90 90", "e8 01").Success {
		t.Fatal("RVA patch failed")
	}
	data, _ := os.ReadFile(path)
	if data[0x210] != 0x90 || data[0x211] != 0x90 {
		t.Fatalf("RVA patch result = %x", data[0x210:0x212])
	}
	if app.ApplyPatchRVA(path, "0x1010", "CC", "FF").Success {
		t.Fatal("gated RVA patch with wrong expectation should fail")
	}
}
