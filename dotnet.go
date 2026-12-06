package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// CLRHeaderInfo describes a .NET CLR header
type CLRHeaderInfo struct {
	Success         bool   `json:"success"`
	Managed         bool   `json:"managed"`
	CB              uint32 `json:"cb"`
	RuntimeMajor    uint16 `json:"runtime_major"`
	RuntimeMinor    uint16 `json:"runtime_minor"`
	MetadataRVA     uint32 `json:"metadata_rva"`
	MetadataSize    uint32 `json:"metadata_size"`
	Flags           uint32 `json:"flags"`
	EntryPointToken uint32 `json:"entry_point_token"`
	Error           string `json:"error"`
}

// MetadataStream describes one CLI metadata stream
type MetadataStream struct {
	Name   string `json:"name"`
	Offset uint32 `json:"offset"`
	Size   uint32 `json:"size"`
}

// MetadataInfo describes the CLI metadata root
type MetadataInfo struct {
	Success    bool             `json:"success"`
	Signature  string           `json:"signature"`
	Version    string           `json:"version"`
	VersionStr string           `json:"version_string"`
	Streams    []MetadataStream `json:"streams"`
	Error      string           `json:"error"`
}

func dataDirectoryRVA(data []byte, index int) (uint32, uint32, bool) {
	if len(data) < 64 {
		return 0, 0, false
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	opt := pe + 24
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	countOff, dirOff := opt+92, opt+96
	if magic == 0x20b {
		countOff, dirOff = opt+108, opt+112
	}
	count := int(binary.LittleEndian.Uint32(data[countOff : countOff+4]))
	if index >= count {
		return 0, 0, false
	}
	off := dirOff + int64(index)*8
	if off+8 > int64(len(data)) {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(data[off : off+4]), binary.LittleEndian.Uint32(data[off+4 : off+8]), true
}

// IsManaged reports whether a PE file is a managed .NET assembly
func (a *App) IsManaged(filePath string) bool {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false
	}
	rva, size, ok := dataDirectoryRVA(data, 14)
	if !ok || rva == 0 || size == 0 {
		return false
	}
	offset, ok := rvaToOffset(data, rva)
	if !ok || offset+8 > int64(len(data)) {
		return false
	}
	return binary.LittleEndian.Uint32(data[offset:offset+4]) >= 0x48 // cb size sanity
}

// CLRHeader parses the IMAGE_COR20_HEADER
func (a *App) CLRHeader(filePath string) *CLRHeaderInfo {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &CLRHeaderInfo{Error: "Failed to read file"}
	}
	rva, _, ok := dataDirectoryRVA(data, 14)
	if !ok || rva == 0 {
		return &CLRHeaderInfo{Error: "No CLR header", Managed: false}
	}
	offset, ok := rvaToOffset(data, rva)
	if !ok || offset+72 > int64(len(data)) {
		return &CLRHeaderInfo{Error: "Invalid CLR header offset", Managed: false}
	}
	h := data[offset : offset+72]
	return &CLRHeaderInfo{
		Success:         true,
		Managed:         true,
		CB:              binary.LittleEndian.Uint32(h[0:4]),
		RuntimeMajor:    binary.LittleEndian.Uint16(h[4:6]),
		RuntimeMinor:    binary.LittleEndian.Uint16(h[6:8]),
		MetadataRVA:     binary.LittleEndian.Uint32(h[8:12]),
		MetadataSize:    binary.LittleEndian.Uint32(h[12:16]),
		Flags:           binary.LittleEndian.Uint32(h[16:20]),
		EntryPointToken: binary.LittleEndian.Uint32(h[20:24]),
	}
}

// MetadataInfo parses the CLI metadata root and stream headers
func (a *App) MetadataInfo(filePath string) *MetadataInfo {
	clr := a.CLRHeader(filePath)
	if !clr.Success || !clr.Managed {
		return &MetadataInfo{Error: clr.Error}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &MetadataInfo{Error: "Failed to read file"}
	}
	base, ok := rvaToOffset(data, clr.MetadataRVA)
	if !ok || base+16 > int64(len(data)) {
		return &MetadataInfo{Error: "Invalid metadata RVA"}
	}
	m := data[base:]
	if len(m) < 16 || binary.LittleEndian.Uint32(m[0:4]) != 0x424A5342 {
		return &MetadataInfo{Error: "Bad metadata signature", Signature: "invalid"}
	}
	major := binary.LittleEndian.Uint16(m[4:6])
	minor := binary.LittleEndian.Uint16(m[6:8])
	versionLen := int(binary.LittleEndian.Uint32(m[12:16]))
	versionStr := ""
	if versionLen > 0 && 16+versionLen <= len(m) {
		versionStr = strings.TrimRight(string(m[16:16+versionLen]), "\x00")
	}
	pos := 16 + versionLen
	if pos%4 != 0 {
		pos += 4 - pos%4
	}
	if pos+4 > len(m) {
		return &MetadataInfo{Error: "Truncated metadata"}
	}
	numStreams := int(binary.LittleEndian.Uint16(m[pos+2 : pos+4]))
	pos += 4
	streams := make([]MetadataStream, 0, numStreams)
	for i := 0; i < numStreams; i++ {
		if pos+8 > len(m) {
			break
		}
		offset := binary.LittleEndian.Uint32(m[pos : pos+4])
		size := binary.LittleEndian.Uint32(m[pos+4 : pos+8])
		nameStart := pos + 8
		nameEnd := nameStart
		for nameEnd < len(m) && m[nameEnd] != 0 {
			nameEnd++
		}
		name := string(m[nameStart:nameEnd])
		streams = append(streams, MetadataStream{Name: name, Offset: offset, Size: size})
		nameLen := (nameEnd - nameStart) + 1
		if nameLen%4 != 0 {
			nameLen += 4 - nameLen%4
		}
		pos = nameStart + nameLen
	}
	return &MetadataInfo{
		Success:    true,
		Signature:  "BSJB",
		Version:    fmt.Sprintf("%d.%d", major, minor),
		VersionStr: versionStr,
		Streams:    streams,
	}
}

// PatchDotNetString replaces a same-length string in a managed assembly (ASCII + UTF-16LE + #US)
func (a *App) PatchDotNetString(filePath string, oldText string, newText string) *PatchResult {
	if len(newText) != len(oldText) {
		return &PatchResult{Success: false, Message: "Length mismatch; .NET string replacement requires equal length"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to read file"}
	}
	// Try ASCII
	if i := strings.Index(string(data), oldText); i >= 0 {
		return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", i), hexEncodeBytes([]byte(newText)))
	}
	// Try UTF-16LE
	oldUnits := utf16.Encode([]rune(oldText))
	wide := make([]byte, len(oldUnits)*2)
	for i, unit := range oldUnits {
		binary.LittleEndian.PutUint16(wide[i*2:i*2+2], unit)
	}
	newUnits := utf16.Encode([]rune(newText))
	newWide := make([]byte, len(newUnits)*2)
	for i, unit := range newUnits {
		binary.LittleEndian.PutUint16(newWide[i*2:i*2+2], unit)
	}
	for i := 0; i+len(wide) <= len(data); i++ {
		if string(data[i:i+len(wide)]) == string(wide) {
			return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", i), hexEncodeBytes(newWide))
		}
	}
	return &PatchResult{Success: false, Message: "String not found"}
}

func hexEncodeBytes(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
