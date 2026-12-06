package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// AppVersion is the current build version
const AppVersion = "0.3.0"

// App struct
type App struct {
	ctx context.Context

	mu      sync.Mutex
	uiMu    sync.Mutex
	backup  map[string][]byte
	patched map[string]bool
	mcp     *MCPServer
}

// NewApp creates a new App application struct
func NewApp() *App {
	a := &App{
		backup:  make(map[string][]byte),
		patched: make(map[string]bool),
	}
	a.mcp = NewMCPServer(a)
	return a
}

// startup is called when the app starts
func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if os.Getenv("MODERPLUS_MCP_AUTOSTART") != "" {
		a.mcp.Start(7788)
	}
}

// TargetInfo represents the metadata of a loaded PE file
type TargetInfo struct {
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	Size          int64  `json:"size"`
	Arch          string `json:"arch"`
	Subsystem     string `json:"subsystem"`
	EntryPointRVA string `json:"entry_point_rva"`
	ImageBase     string `json:"image_base"`
	Loaded        bool   `json:"loaded"`
	Error         string `json:"error"`
}

// PatchResult represents the result of applying a patch
type PatchResult struct {
	Success       bool   `json:"success"`
	NewHash       string `json:"new_hash"`
	Message       string `json:"message"`
	PatchedOffset int    `json:"patched_offset"`
	PatchedBytes  int    `json:"patched_bytes"`
}

// RollbackResult represents the result of a rollback
type RollbackResult struct {
	Error string `json:"error"`
}

// SectionData represents extracted section data
type SectionData struct {
	Success     bool   `json:"success"`
	Name        string `json:"name"`
	VirtualSize int    `json:"virtual_size"`
	RawSize     int    `json:"raw_size"`
	DataHex     string `json:"data_hex"`
}

// StringResult represents search results
type StringResult struct {
	Success bool     `json:"success"`
	Strings []string `json:"strings"`
}

// LoadTarget loads a Windows PE file and extracts its fingerprint and metadata
func (a *App) LoadTarget(filePath string) *TargetInfo {
	fail := func(message string) *TargetInfo {
		return &TargetInfo{Loaded: false, Path: filePath, Error: message}
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fail(fmt.Sprintf("Failed to read file: %v", err))
	}
	if len(data) < 64 {
		return fail("File too small to be a PE")
	}
	if data[0] != 'M' || data[1] != 'Z' {
		return fail("File does not have MZ DOS signature")
	}

	peOffset := int64(binary.LittleEndian.Uint32(data[60:64]))
	if peOffset < 64 || peOffset+24 > int64(len(data)) {
		return fail("Invalid PE: bad PE header offset")
	}
	if data[peOffset] != 'P' || data[peOffset+1] != 'E' || data[peOffset+2] != 0 || data[peOffset+3] != 0 {
		return fail("File does not have PE signature")
	}

	// COFF header: Machine (2), NumberOfSections (2), TimeDateStamp (4), ...
	machine := binary.LittleEndian.Uint16(data[peOffset+4 : peOffset+6])
	arch := "unknown"
	switch machine {
	case 0x8664:
		arch = "amd64"
	case 0x14c:
		arch = "x86"
	}

	// Optional header starts 24 bytes after the PE signature (4 sig + 20 COFF)
	optionalStart := peOffset + 24
	if optionalStart+70 > int64(len(data)) {
		return fail("Invalid PE: truncated optional header")
	}

	optionalMagic := binary.LittleEndian.Uint16(data[optionalStart : optionalStart+2])

	// AddressOfEntryPoint is at offset 16 in both PE32 and PE32+ optional headers
	entryPointRVA := binary.LittleEndian.Uint32(data[optionalStart+16 : optionalStart+20])

	var imageBase uint64
	if optionalMagic == 0x20b { // PE32+: ImageBase at 24, 8 bytes
		imageBase = binary.LittleEndian.Uint64(data[optionalStart+24 : optionalStart+32])
	} else { // PE32: ImageBase at 28, 4 bytes
		imageBase = uint64(binary.LittleEndian.Uint32(data[optionalStart+28 : optionalStart+32]))
	}

	subsystemName := "unknown"
	subsystem := binary.LittleEndian.Uint16(data[optionalStart+68 : optionalStart+70])
	switch subsystem {
	case 2:
		subsystemName = "Windows GUI (legacy)"
	case 3:
		subsystemName = "Windows Console"
	case 4:
		subsystemName = "Windows GUI"
	}

	sum := sha256.Sum256(data)
	return &TargetInfo{
		Path:          filePath,
		SHA256:        fmt.Sprintf("%x", sum),
		Size:          int64(len(data)),
		Arch:          arch,
		Subsystem:     subsystemName,
		EntryPointRVA: fmt.Sprintf("0x%x", entryPointRVA),
		ImageBase:     fmt.Sprintf("0x%x", imageBase),
		Loaded:        true,
	}
}

// backupDir returns the directory where persistent original-file backups live
func backupDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "ModerPlus", "backups")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// backupPath returns the backup file path for a given target
func backupPath(filePath string) (string, error) {
	dir, err := backupDir()
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(filePath)
	if err != nil {
		abs = filepath.Clean(filePath)
	}
	sum := sha256.Sum256([]byte(strings.ToLower(abs)))
	return filepath.Join(dir, fmt.Sprintf("%x.bak", sum)), nil
}

// atomicWrite writes data to path via a temp file and rename, preserving mode
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".modplus-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// parseHexOffset parses a hex offset such as "0x1000" or "1A2F"
func parseHexOffset(value string) (int64, error) {
	text := strings.TrimSpace(value)
	text = strings.TrimPrefix(text, "0x")
	text = strings.TrimPrefix(text, "0X")
	if text == "" {
		return 0, fmt.Errorf("empty offset")
	}
	return strconv.ParseInt(text, 16, 64)
}

// parseHexBytes parses hex bytes, accepting separated pairs (90 90) and
// contiguous strings (9090) as well as 0x-prefixed pairs.
func parseHexBytes(value string) ([]byte, error) {
	var out []byte
	for _, part := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	}) {
		text := strings.TrimSpace(part)
		text = strings.TrimPrefix(text, "0x")
		text = strings.TrimPrefix(text, "0X")
		if text == "" {
			continue
		}
		if len(text)%2 != 0 {
			return nil, fmt.Errorf("invalid byte sequence %q", part)
		}
		for i := 0; i < len(text); i += 2 {
			b, err := strconv.ParseUint(text[i:i+2], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("invalid byte %q", text[i:i+2])
			}
			out = append(out, byte(b))
		}
	}
	return out, nil
}

// ApplyPatch applies a byte patch to a file, keeping a persistent original backup
func (a *App) ApplyPatch(filePath string, offsetStr string, bytesStr string) *PatchResult {
	fail := func(message string) *PatchResult {
		a.mcp.Log("ui", "apply_patch", filePath+" @ "+offsetStr, false)
		return &PatchResult{Success: false, Message: message}
	}

	offset, err := parseHexOffset(offsetStr)
	if err != nil {
		return fail("Invalid offset - use hex like 0x1000")
	}
	newBytes, err := parseHexBytes(bytesStr)
	if err != nil {
		return fail(err.Error())
	}
	if len(newBytes) == 0 {
		return fail("No bytes provided")
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fail("Failed to read file")
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return fail("Failed to stat file")
	}
	if offset < 0 || offset >= int64(len(data)) {
		return fail("Offset out of range")
	}
	if offset+int64(len(newBytes)) > int64(len(data)) {
		return fail("Patch extends beyond file")
	}

	// Save a restore point and the persistent original before writing
	if err := snapshotHistory(filePath, data); err != nil {
		return fail("Failed to save restore point: " + err.Error())
	}
	backup, err := backupPath(filePath)
	if err != nil {
		return fail("Failed to resolve backup location: " + err.Error())
	}
	a.mu.Lock()
	hasBackup := a.patched[filePath]
	if !hasBackup {
		if _, statErr := os.Stat(backup); statErr == nil {
			hasBackup = true
		}
	}
	if !hasBackup {
		if err := atomicWrite(backup, data, 0o600); err != nil {
			a.mu.Unlock()
			return fail("Failed to create backup: " + err.Error())
		}
		a.backup[filePath] = append([]byte(nil), data...)
		a.patched[filePath] = true
	}
	a.mu.Unlock()

	patched := append([]byte(nil), data...)
	copy(patched[offset:offset+int64(len(newBytes))], newBytes)
	if err := atomicWrite(filePath, patched, info.Mode().Perm()); err != nil {
		return fail("Failed to write file: " + err.Error())
	}

	a.mu.Lock()
	a.patched[filePath] = true
	a.mu.Unlock()

	sum := sha256.Sum256(patched)
	a.mcp.Log("ui", "apply_patch", fmt.Sprintf("%s @ 0x%x (%d bytes)", filePath, offset, len(newBytes)), true)
	return &PatchResult{
		Success:       true,
		NewHash:       fmt.Sprintf("%x", sum),
		Message:       "Patch applied successfully",
		PatchedOffset: int(offset),
		PatchedBytes:  len(newBytes),
	}
}

// Rollback restores the original file from its persistent backup
func (a *App) Rollback(filePath string) *RollbackResult {
	fail := func(message string) *RollbackResult {
		a.mcp.Log("ui", "rollback", filePath, false)
		return &RollbackResult{Error: message}
	}

	backup, err := backupPath(filePath)
	if err != nil {
		return fail("Failed to resolve backup: " + err.Error())
	}

	a.mu.Lock()
	original, ok := a.backup[filePath]
	a.mu.Unlock()

	if !ok {
		original, err = os.ReadFile(backup)
		if err != nil {
			return fail("No backup available for this file")
		}
	}

	info, err := os.Stat(filePath)
	mode := os.FileMode(0o600)
	if err == nil {
		mode = info.Mode().Perm()
	}
	if err := atomicWrite(filePath, original, mode); err != nil {
		return fail("Failed to restore file: " + err.Error())
	}

	a.mu.Lock()
	delete(a.backup, filePath)
	delete(a.patched, filePath)
	a.mu.Unlock()
	_ = os.Remove(backup)

	a.mcp.Log("ui", "rollback", filePath, true)
	return &RollbackResult{Error: ""}
}

// GetSectionData returns raw data of a named PE section as hex
func (a *App) GetSectionData(filePath string, sectionName string) *SectionData {
	data, err := os.ReadFile(filePath)
	if err != nil || len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return &SectionData{Success: false}
	}
	peOffset := int64(binary.LittleEndian.Uint32(data[60:64]))
	if peOffset < 64 || peOffset+24 > int64(len(data)) {
		return &SectionData{Success: false}
	}
	numSections := int(binary.LittleEndian.Uint16(data[peOffset+6 : peOffset+8]))
	sectionStart := peOffset + 24 + int64(binary.LittleEndian.Uint16(data[peOffset+20:peOffset+22]))

	for i := 0; i < numSections; i++ {
		offset := sectionStart + int64(i)*40
		if offset+40 > int64(len(data)) {
			break
		}
		raw := data[offset : offset+8]
		last := len(raw) - 1
		for last >= 0 && raw[last] == 0 {
			last--
		}
		name := string(raw[:last+1])
		if strings.EqualFold(name, sectionName) {
			virtualSize := int(binary.LittleEndian.Uint32(data[offset+8 : offset+12]))
			rawSize := int(binary.LittleEndian.Uint32(data[offset+16 : offset+20]))
			rawStart := int(binary.LittleEndian.Uint32(data[offset+20 : offset+24]))
			if rawStart < 0 || rawSize < 0 || rawStart+rawSize > len(data) {
				return &SectionData{Success: false}
			}
			return &SectionData{
				Success:     true,
				Name:        name,
				VirtualSize: virtualSize,
				RawSize:     rawSize,
				DataHex:     fmt.Sprintf("%x", data[rawStart:rawStart+rawSize]),
			}
		}
	}
	return &SectionData{Success: false}
}

// StringsInSection extracts printable ASCII strings from a binary
func (a *App) StringsInSection(filePath string, minLength int) *StringResult {
	data, err := os.ReadFile(filePath)
	if err != nil || len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return &StringResult{Success: false}
	}
	if minLength < 1 {
		minLength = 4
	}

	var found []string
	current := strings.Builder{}
	flush := func() {
		if current.Len() >= minLength {
			found = append(found, current.String())
		}
		current.Reset()
	}
	for _, b := range data {
		if b >= 32 && b <= 126 {
			current.WriteByte(b)
		} else {
			flush()
		}
	}
	flush()
	return &StringResult{Success: true, Strings: found}
}

// AppInfo returns information about this app and its capabilities
func (a *App) AppInfo() map[string]interface{} {
	tools := a.mcp.tools()
	return map[string]interface{}{
		"name":    "ModerPlus",
		"version": AppVersion,
		"kind":    "AI Agent Workstation for PE Modding",
		"tools":   len(tools),
		"capabilities": []string{
			"pe-inspection", "section-tables", "rva-mapping", "disassembly",
			"import-export-parsing", "data-directories", "code-caves",
			"wildcard-signatures", "string-scanning", "binary-patching",
			"rva-patching", "gated-batch-patching", "patch-preview",
			"patch-history", "undo", "patch-projects", "audit-log", "mcp-bridge",
		},
		"mcp": a.mcp.Status(),
	}
}
