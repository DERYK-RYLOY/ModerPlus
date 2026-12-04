package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAssembler(t *testing.T) {
	app := NewApp()

	cases := []struct {
		instruction string
		current     string
		want        string
	}{
		{"nop", "0x0", "90"},
		{"nop 3", "0x0", "909090"},
		{"int3", "0x0", "cc"},
		{"ret", "0x0", "c3"},
		{"xor eax,eax", "0x0", "31c0"},
		{"mov eax,0x11223344", "0x0", "b844332211"},
		{"90 90", "0x0", "9090"},
	}
	for _, tc := range cases {
		result := app.Assemble(tc.instruction, tc.current)
		if !result.Success || result.Bytes != tc.want {
			t.Fatalf("Assemble(%q) = %+v, want %s", tc.instruction, result, tc.want)
		}
	}

	// Near jump: E9 + rel32 targeting 0x1000 from 0x0 => rel = 0x1000 - 5
	branch := app.Assemble("jmp 0x1000", "0x0")
	if !branch.Success || branch.Bytes != "e9fb0f0000" {
		t.Fatalf("jmp encoding = %+v", branch)
	}
}

func TestAssemblePatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "code.bin")
	original := []byte{0x90, 0x90, 0x90, 0x90, 0x90, 0x90}
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	app := NewApp()

	bad := app.AssemblePatch(path, "0x0", "int3", "FF")
	if bad.Success {
		t.Fatal("gated assemble patch with wrong expectation should fail")
	}

	result := app.AssemblePatch(path, "0x0", "nop 2", "9090")
	if !result.Success || result.PatchedBytes != 2 {
		t.Fatalf("assemble patch = %+v", result)
	}
	if undo := app.UndoLast(path); undo.Error != "" {
		t.Fatal("undo after assemble patch failed:", undo.Error)
	}
	data, _ := os.ReadFile(path)
	if string(data) != string(original) {
		t.Fatalf("undo result = %x", data)
	}
}
