package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestBinaryInfoImportsExports(t *testing.T) {
	data := make([]byte, 2048)
	copy(data[0:2], "MZ")
	binary.LittleEndian.PutUint32(data[0x3c:0x40], 0x80)
	pe := 0x80
	copy(data[pe:pe+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(data[pe+4:pe+6], 0x14c)
	binary.LittleEndian.PutUint16(data[pe+6:pe+8], 2)
	binary.LittleEndian.PutUint16(data[pe+20:pe+22], 224)

	opt := pe + 24
	binary.LittleEndian.PutUint16(data[opt:opt+2], 0x10b)
	binary.LittleEndian.PutUint32(data[opt+92:opt+96], 16)
	binary.LittleEndian.PutUint32(data[opt+96:opt+100], 0x2200)  // export dir
	binary.LittleEndian.PutUint32(data[opt+104:opt+108], 0x2000) // import dir

	sec := opt + 224
	copy(data[sec:sec+5], ".text")
	binary.LittleEndian.PutUint32(data[sec+8:sec+12], 0x100)
	binary.LittleEndian.PutUint32(data[sec+12:sec+16], 0x1000)
	binary.LittleEndian.PutUint32(data[sec+16:sec+20], 0x100)
	binary.LittleEndian.PutUint32(data[sec+20:sec+24], 0x200)
	binary.LittleEndian.PutUint32(data[sec+36:sec+40], 0x60000020)

	sec2 := sec + 40
	copy(data[sec2:sec2+7], ".rdata")
	binary.LittleEndian.PutUint32(data[sec2+8:sec2+12], 0x400)
	binary.LittleEndian.PutUint32(data[sec2+12:sec2+16], 0x2000)
	binary.LittleEndian.PutUint32(data[sec2+16:sec2+20], 0x400)
	binary.LittleEndian.PutUint32(data[sec2+20:sec2+24], 0x400)
	binary.LittleEndian.PutUint32(data[sec2+36:sec2+40], 0x40000040)

	// Import descriptor (raw 0x400 = RVA 0x2000)
	binary.LittleEndian.PutUint32(data[0x400:0x404], 0x2100) // OriginalFirstThunk
	binary.LittleEndian.PutUint32(data[0x40c:0x410], 0x2040) // Name RVA
	copy(data[0x440:], "KERNEL32.dll\x00")
	binary.LittleEndian.PutUint32(data[0x500:0x504], 0x2050) // hint/name RVA
	binary.LittleEndian.PutUint16(data[0x450:0x452], 0)
	copy(data[0x452:], "ExitProcess\x00")

	// Export directory (raw 0x600 = RVA 0x2200)
	binary.LittleEndian.PutUint32(data[0x610:0x614], 1)      // Base
	binary.LittleEndian.PutUint32(data[0x614:0x618], 1)      // NumberOfFunctions
	binary.LittleEndian.PutUint32(data[0x618:0x61c], 1)      // NumberOfNames
	binary.LittleEndian.PutUint32(data[0x61c:0x620], 0x2370) // AddressOfFunctions
	binary.LittleEndian.PutUint32(data[0x620:0x624], 0x2340) // AddressOfNames
	binary.LittleEndian.PutUint32(data[0x624:0x628], 0x2360) // AddressOfNameOrdinals
	binary.LittleEndian.PutUint32(data[0x740:0x744], 0x2350) // names[0]
	copy(data[0x750:], "MyFunc\x00")
	binary.LittleEndian.PutUint16(data[0x760:0x762], 0)
	binary.LittleEndian.PutUint32(data[0x770:0x774], 0x1000)

	path := filepath.Join(t.TempDir(), "binary.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	info := NewApp().BinaryInfo(path)
	if !info.Success {
		t.Fatalf("binary info failed: %s", info.Error)
	}
	if len(info.Imports) != 1 || info.Imports[0].DLL != "KERNEL32.dll" {
		t.Fatalf("imports = %+v", info.Imports)
	}
	found := false
	for _, name := range info.Imports[0].Functions {
		if name == "ExitProcess" {
			found = true
		}
	}
	if !found {
		t.Fatalf("import functions = %+v", info.Imports[0].Functions)
	}
	if len(info.Exports) != 1 || info.Exports[0].Name != "MyFunc" || info.Exports[0].Ordinal != 1 {
		t.Fatalf("exports = %+v", info.Exports)
	}
}
