package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func syntheticPE(magic uint16, entry uint32, imageBase uint64) []byte {
	data := make([]byte, 512)
	copy(data[0:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x80)

	pe := 0x80
	copy(data[pe:pe+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[pe+4:pe+6], 0x14c) // x86
	binary.LittleEndian.PutUint16(data[pe+6:pe+8], 1)     // one section
	binary.LittleEndian.PutUint16(data[pe+20:pe+22], 224) // optional header size

	opt := pe + 24
	binary.LittleEndian.PutUint16(data[opt:opt+2], magic)
	binary.LittleEndian.PutUint32(data[opt+16:opt+20], entry)
	if magic == 0x20b {
		binary.LittleEndian.PutUint64(data[opt+24:opt+32], imageBase)
	} else {
		binary.LittleEndian.PutUint32(data[opt+28:opt+32], uint32(imageBase))
	}
	binary.LittleEndian.PutUint16(data[opt+68:opt+70], 3) // console subsystem
	return data
}

func TestPEHeaderOffsets(t *testing.T) {
	cases := []struct {
		name      string
		magic     uint16
		imageBase uint64
		wantBase  string
	}{
		{"PE32", 0x10b, 0x400000, "0x400000"},
		{"PE32+", 0x20b, 0x140000000, "0x140000000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sample.exe")
			if err := os.WriteFile(path, syntheticPE(tc.magic, 0x1000, tc.imageBase), 0o600); err != nil {
				t.Fatal(err)
			}
			info := NewApp().LoadTarget(path)
			if !info.Loaded {
				t.Fatalf("target not loaded: %s", info.Error)
			}
			if info.EntryPointRVA != "0x1000" {
				t.Fatalf("entry point = %s, want 0x1000", info.EntryPointRVA)
			}
			if info.ImageBase != tc.wantBase {
				t.Fatalf("image base = %s, want %s", info.ImageBase, tc.wantBase)
			}
			if info.Arch != "x86" || info.Subsystem != "Windows Console" {
				t.Fatalf("arch/subsystem = %s/%s", info.Arch, info.Subsystem)
			}
		})
	}
}

func TestBackupPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "persist.bin")
	original := []byte{0x01, 0x02, 0x03, 0x04}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	first := NewApp()
	result := first.ApplyPatch(path, "0x1", "AA")
	if !result.Success {
		t.Fatalf("patch failed: %s", result.Message)
	}

	// A fresh App has no in-memory backup; it must restore from disk
	second := NewApp()
	if rollback := second.Rollback(path); rollback.Error != "" {
		t.Fatal("rollback failed:", rollback.Error)
	}
	restored, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, original) {
		t.Fatalf("restored = %x, want %x", restored, original)
	}
}

func TestToolFailuresAreReported(t *testing.T) {
	app := NewApp()
	_, ok := app.mcp.callTool("load_target", map[string]interface{}{"path": "C:\\does-not-exist.exe"})
	if ok {
		t.Fatal("failed load_target reported as success")
	}
	_, ok = app.mcp.callTool("unknown_tool", map[string]interface{}{})
	if ok {
		t.Fatal("unknown tool reported as success")
	}
}
