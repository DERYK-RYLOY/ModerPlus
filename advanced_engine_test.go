package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func peWithSection(t *testing.T) string {
	t.Helper()
	data := make([]byte, 1024)
	copy(data[0:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x80)
	pe := 0x80
	copy(data[pe:pe+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[pe+4:pe+6], 0x14c)
	binary.LittleEndian.PutUint16(data[pe+6:pe+8], 1)
	binary.LittleEndian.PutUint16(data[pe+20:pe+22], 224)
	opt := pe + 24
	binary.LittleEndian.PutUint16(data[opt:opt+2], 0x10b)
	binary.LittleEndian.PutUint32(data[opt+16:opt+20], 0x1000)
	binary.LittleEndian.PutUint32(data[opt+28:opt+32], 0x400000)

	sec := opt + 224
	copy(data[sec:sec+5], ".text")
	binary.LittleEndian.PutUint32(data[sec+8:sec+12], 0x300)
	binary.LittleEndian.PutUint32(data[sec+12:sec+16], 0x1000)
	binary.LittleEndian.PutUint32(data[sec+16:sec+20], 0x300)
	binary.LittleEndian.PutUint32(data[sec+20:sec+24], 0x200)
	binary.LittleEndian.PutUint32(data[sec+36:sec+40], 0xE0000020)

	copy(data[0x210:0x216], []byte{0xE8, 0x01, 0x02, 0x03, 0x04, 0x90})
	copy(data[0x300:0x307], []byte("LICENSE"))

	path := filepath.Join(t.TempDir(), "engine.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSectionsAndRVAMapping(t *testing.T) {
	path := peWithSection(t)
	app := NewApp()

	sections := app.ListSections(path)
	if !sections.Success || len(sections.Sections) != 1 {
		t.Fatalf("sections = %+v", sections)
	}
	sec := sections.Sections[0]
	if sec.Name != ".text" || sec.RawOffset != 0x200 || !sec.Executable || !sec.Writable {
		t.Fatalf("section = %+v", sec)
	}

	mapped := app.RVAFileOffset(path, "0x1010")
	if !mapped.Success || mapped.FileOffset != "0x210" || mapped.Section != ".text" {
		t.Fatalf("RVA mapping = %+v", mapped)
	}
}

func TestPatternAndStringScanning(t *testing.T) {
	path := peWithSection(t)
	app := NewApp()

	pattern := app.FindPattern(path, "E8 ?? ?? ?? ?? 90")
	if !pattern.Success || pattern.Count != 1 || pattern.Matches[0].Offset != 0x210 {
		t.Fatalf("pattern scan = %+v", pattern)
	}

	strings := app.FindString(path, "LICENSE")
	if !strings.Success || strings.Count == 0 {
		t.Fatalf("string scan = %+v", strings)
	}
	foundASCII := false
	for _, m := range strings.Matches {
		if m.Encoding == "ascii" && m.Offset == 0x300 {
			foundASCII = true
		}
	}
	if !foundASCII {
		t.Fatal("ASCII string not located at expected offset")
	}
}

func TestPreviewAndGatedBatchPatch(t *testing.T) {
	path := peWithSection(t)
	app := NewApp()

	preview := app.PreviewPatch(path, "0x210", "90 90")
	if !preview.Success || preview.Original != "e801" {
		t.Fatalf("preview = %+v", preview)
	}

	bad := app.ApplyPatchBatch(path, `[{"offset":"0x210","bytes":"90 90","expect":"FFFF"}]`)
	if bad.Success {
		t.Fatal("patch with wrong expected bytes should fail")
	}

	ops := `[{"offset":"0x210","bytes":"90 90","expect":"e8 01"},{"offset":"0x214","bytes":"CC"}]`
	result := app.ApplyPatchBatch(path, ops)
	if !result.Success || result.PatchedBytes != 3 {
		t.Fatalf("batch patch = %+v", result)
	}

	rollback := app.Rollback(path)
	if rollback.Error != "" {
		t.Fatal("rollback failed:", rollback.Error)
	}
	data, _ := os.ReadFile(path)
	if data[0x210] != 0xE8 || data[0x214] != 0x04 {
		t.Fatal("rollback did not restore original bytes")
	}
}
