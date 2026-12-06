package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Instruction describes one decoded x86/x64 instruction
type Instruction struct {
	Offset   int64  `json:"offset"`
	Bytes    string `json:"bytes"`
	Mnemonic string `json:"mnemonic"`
	Length   int    `json:"length"`
}

// DisassemblyResult holds decoded instructions
type DisassemblyResult struct {
	Success      bool          `json:"success"`
	Instructions []Instruction `json:"instructions"`
	Error        string        `json:"error"`
}

// DataDirectory describes one PE data directory entry
type DataDirectory struct {
	Name string `json:"name"`
	RVA  uint32 `json:"rva"`
	Size uint32 `json:"size"`
}

// DirectoryResult holds PE data directories
type DirectoryResult struct {
	Success     bool            `json:"success"`
	Directories []DataDirectory `json:"directories"`
	Error       string          `json:"error"`
}

// ImportInfo describes one imported DLL
type ImportInfo struct {
	DLL       string   `json:"dll"`
	Functions []string `json:"functions"`
}

// ExportInfo describes one exported function name
type ExportInfo struct {
	Name     string `json:"name"`
	Ordinal  uint32 `json:"ordinal"`
	Function string `json:"function_rva"`
}

// BinaryInfo holds imports and exports
type BinaryInfo struct {
	Success bool         `json:"success"`
	Imports []ImportInfo `json:"imports"`
	Exports []ExportInfo `json:"exports"`
	Error   string       `json:"error"`
}

// CodeCave describes a run of unused padding bytes
type CodeCave struct {
	FileOffset string `json:"file_offset"`
	RVA        string `json:"rva"`
	Size       int    `json:"size"`
	Section    string `json:"section"`
	Fill       string `json:"fill"`
}

// CodeCaveResult holds discovered code caves
type CodeCaveResult struct {
	Success bool       `json:"success"`
	Caves   []CodeCave `json:"caves"`
	Count   int        `json:"count"`
	Error   string     `json:"error"`
}

// HistoryEntry describes one stored pre-patch snapshot
type HistoryEntry struct {
	Sequence int    `json:"sequence"`
	Hash     string `json:"hash"`
	Size     int64  `json:"size"`
}

// HistoryResult holds patch history
type HistoryResult struct {
	Success bool           `json:"success"`
	Entries []HistoryEntry `json:"entries"`
	Error   string         `json:"error"`
}

// ProjectResult is the result of saving a patch project
type ProjectResult struct {
	Success bool   `json:"success"`
	Path    string `json:"path"`
	Error   string `json:"error"`
}

var dataDirectoryNames = []string{
	"export", "import", "resource", "exception", "certificate",
	"relocation", "debug", "architecture", "globalptr", "tls",
	"load_config", "bound_import", "import_address", "delay_import",
	"clr_header", "reserved",
}

var oneByteMnemonics = map[byte]string{
	0x00: "add", 0x01: "add", 0x02: "add", 0x03: "add", 0x04: "add", 0x05: "add",
	0x28: "sub", 0x29: "sub", 0x2A: "sub", 0x2B: "sub", 0x2C: "sub", 0x2D: "sub",
	0x30: "xor", 0x31: "xor", 0x32: "xor", 0x33: "xor", 0x34: "xor", 0x35: "xor",
	0x38: "cmp", 0x39: "cmp", 0x3A: "cmp", 0x3B: "cmp", 0x3C: "cmp", 0x3D: "cmp",
	0x50: "push", 0x58: "pop", 0x68: "push", 0x6A: "push",
	0x70: "jo", 0x71: "jno", 0x72: "jb", 0x73: "jae", 0x74: "je", 0x75: "jne",
	0x76: "jbe", 0x77: "ja", 0x78: "js", 0x79: "jns", 0x7A: "jp", 0x7B: "jnp",
	0x7C: "jl", 0x7D: "jge", 0x7E: "jle", 0x7F: "jg",
	0x84: "test", 0x85: "test", 0x88: "mov", 0x89: "mov", 0x8A: "mov", 0x8B: "mov",
	0x90: "nop", 0x91: "xchg", 0xC3: "ret", 0xC2: "ret", 0xC9: "leave",
	0xE8: "call", 0xE9: "jmp", 0xEB: "jmp", 0xF3: "rep",
	0xC0: "rol", 0xC1: "rol", 0xD0: "rol", 0xD1: "rol",
	0x0F: "extended", 0xCC: "int3", 0x55: "push", 0x5D: "pop",
}

var twoByteMnemonics = map[byte]string{
	0x05: "syscall", 0x1F: "nop", 0x31: "rdtsc", 0x32: "rdtscp", 0xA2: "cpuid",
	0x40: "cmov", 0x41: "cmov", 0x42: "cmov", 0x43: "cmov", 0x44: "cmov",
	0x45: "cmov", 0x46: "cmov", 0x47: "cmov", 0x48: "cmov", 0x49: "cmov",
	0x4A: "cmov", 0x4B: "cmov", 0x4C: "cmov", 0x4D: "cmov", 0x4E: "cmov",
	0x4F: "cmov", 0x84: "je", 0x85: "jne", 0x8F: "jg", 0x90: "sete",
	0xAF: "imul", 0xB6: "movzx", 0xB7: "movzx", 0xBE: "movsx", 0xBF: "movsx",
}

// decodeInstruction decodes one x86/x64 instruction at a file offset.
// It returns the instruction length and a best-effort mnemonic.
func decodeInstruction(data []byte, offset int, mode64 bool) (int, string) {
	i := offset
	operand16, address16 := false, false
	for i < len(data) {
		op := data[i]
		switch op {
		case 0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65:
			i++
		case 0x66:
			operand16 = true
			i++
		case 0x67:
			address16 = true
			i++
		default:
			if mode64 && op >= 0x40 && op <= 0x4F {
				i++
				continue
			}
			goto opcode
		}
	}
opcode:
	if i >= len(data) {
		return 1, "db"
	}
	op := data[i]
	i++

	extended := false
	if op == 0x0F {
		if i >= len(data) {
			return 1, "db"
		}
		op = data[i]
		i++
		extended = true
	}

	hasModRM, immSize, dispSize := true, 0, 0

	if extended {
		switch {
		case op >= 0x80 && op <= 0x8F:
			hasModRM, immSize = false, 4 // near conditional jump
		case op == 0x05, op == 0x06, op == 0x07, op == 0x31, op == 0x32, op == 0xA2:
			hasModRM = false
		default:
			hasModRM = true
		}
		if name, ok := twoByteMnemonics[op]; ok {
			mnem := name
			if op >= 0x80 && op <= 0x8F {
				mnem += " (near)"
			}
			_ = mnem
		}
	} else {
		hasModRM = true
		switch {
		case op >= 0x04 && op <= 0x3D && op%8 == 4:
			hasModRM, immSize = false, 1
		case op >= 0x05 && op <= 0x3D && op%8 == 5:
			hasModRM = false
			if operand16 {
				immSize = 2
			} else {
				immSize = 4
			}
		case op == 0x06, op == 0x07, op == 0x0E, op == 0x16, op == 0x17,
			op == 0x1E, op == 0x1F, op == 0x26, op == 0x27, op == 0x2E,
			op == 0x2F, op == 0x36, op == 0x37, op == 0x3E, op == 0x3F,
			(op >= 0x40 && op <= 0x47 && !mode64), (op >= 0x48 && op <= 0x4F && !mode64),
			(op >= 0x50 && op <= 0x5F), op == 0x60, op == 0x61,
			(op >= 0x90 && op <= 0x9F), (op >= 0xA4 && op <= 0xA7),
			(op >= 0xAA && op <= 0xAF), op == 0xC3, op == 0xC9,
			(op >= 0xCB && op <= 0xCF), op == 0xD7, (op >= 0xEC && op <= 0xEF),
			(op >= 0xF8 && op <= 0xFD):
			hasModRM = false
		case op == 0x68:
			hasModRM = false
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op == 0x69:
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op == 0x6A:
			hasModRM, immSize = false, 1
		case op == 0x6B:
			immSize = 1
		case op >= 0x70 && op <= 0x7F:
			hasModRM, immSize = false, 1
		case op == 0x80, op == 0x82, op == 0x83:
			immSize = 1
		case op == 0x81:
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case (op >= 0xA0 && op <= 0xA3):
			hasModRM = false
			immSize = 4
			if address16 {
				immSize = 2
			}
		case op == 0xA8:
			hasModRM, immSize = false, 1
		case op == 0xA9:
			hasModRM = false
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op >= 0xB0 && op <= 0xB7:
			hasModRM, immSize = false, 1
		case op >= 0xB8 && op <= 0xBF:
			hasModRM = false
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op == 0xC0, op == 0xC1:
			immSize = 1
		case op == 0xC2:
			hasModRM, immSize = false, 2
		case op == 0xC4, op == 0xC5:
			if mode64 {
				hasModRM = false // VEX prefix, simplified
			}
		case op == 0xC6:
			immSize = 1
		case op == 0xC7:
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op == 0xC8:
			hasModRM, immSize = false, 3
		case op == 0xCA:
			hasModRM, immSize = false, 2
		case op == 0xD4, op == 0xD5:
			hasModRM, immSize = false, 1
		case (op >= 0xD8 && op <= 0xDF):
			hasModRM = true
		case op >= 0xE0 && op <= 0xE3:
			hasModRM, immSize = false, 1
		case op >= 0xE4 && op <= 0xE7:
			hasModRM, immSize = false, 1
		case op == 0xE8, op == 0xE9:
			hasModRM, immSize = false, 4
		case op == 0xEA:
			hasModRM, immSize = false, 6
		case op == 0xEB:
			hasModRM, immSize = false, 1
		case op == 0xF6:
			immSize = 1 // only for TEST / group3 reg 0-1; harmless for length of most F6 ops
		case op == 0xF7:
			immSize = 4
			if operand16 {
				immSize = 2
			}
		case op == 0xFE, op == 0xFF:
			hasModRM = true
		}
	}

	if hasModRM && i < len(data) {
		modrm := data[i]
		i++
		mod, rm := int(modrm>>6), int(modrm&7)
		if mod != 3 {
			if address16 {
				switch mod {
				case 0:
					if rm == 6 {
						dispSize = 2
					}
				case 1:
					dispSize = 1
				case 2:
					dispSize = 2
				}
			} else {
				if rm == 4 {
					if i < len(data) {
						sib := data[i]
						i++
						if mod == 0 && int(sib&7) == 5 {
							dispSize = 4
						}
					}
				} else if mod == 0 && rm == 5 {
					dispSize = 4
				}
				if mod == 1 {
					dispSize = 1
				} else if mod == 2 {
					dispSize = 4
				}
			}
			i += dispSize
		}
	}
	i += immSize
	if i > len(data) {
		i = len(data)
	}

	mnemonic := ""
	if extended {
		mnemonic = twoByteMnemonics[op]
	} else {
		mnemonic = oneByteMnemonics[op]
	}
	if mnemonic == "" {
		mnemonic = fmt.Sprintf("op_%02x", op)
	}
	return i - offset, mnemonic
}

// Disassemble decodes machine instructions at a file offset
func (a *App) Disassemble(filePath string, offsetValue string, count int) *DisassemblyResult {
	offset, err := parseNumber(offsetValue)
	if err != nil || offset < 0 {
		return &DisassemblyResult{Error: "Invalid offset"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &DisassemblyResult{Error: "Failed to read file"}
	}
	if offset >= int64(len(data)) {
		return &DisassemblyResult{Error: "Offset out of range"}
	}
	if count < 1 {
		count = 16
	}
	if count > 256 {
		count = 256
	}
	mode64 := false
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	if pe+26 <= int64(len(data)) {
		mode64 = binary.LittleEndian.Uint16(data[pe+24:pe+26]) == 0x20b
	}

	instructions := make([]Instruction, 0, count)
	pos := int(offset)
	for len(instructions) < count && pos < len(data) {
		length, mnemonic := decodeInstruction(data, pos, mode64)
		if length < 1 {
			length = 1
		}
		end := pos + length
		if end > len(data) {
			end = len(data)
		}
		instructions = append(instructions, Instruction{
			Offset:   int64(pos),
			Bytes:    fmt.Sprintf("%x", data[pos:end]),
			Mnemonic: mnemonic,
			Length:   end - pos,
		})
		pos = end
	}
	return &DisassemblyResult{Success: true, Instructions: instructions}
}

// DataDirectories returns the PE data directory table
func (a *App) DataDirectories(filePath string) *DirectoryResult {
	data, err := os.ReadFile(filePath)
	if err != nil || len(data) < 64 {
		return &DirectoryResult{Error: "Failed to read file"}
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	if pe < 64 || pe+24 > int64(len(data)) {
		return &DirectoryResult{Error: "Invalid PE"}
	}
	opt := pe + 24
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	countOff, dirOff := opt+92, opt+96
	if magic == 0x20b {
		countOff, dirOff = opt+108, opt+112
	}
	if countOff+4 > int64(len(data)) {
		return &DirectoryResult{Error: "Truncated optional header"}
	}
	count := int(binary.LittleEndian.Uint32(data[countOff : countOff+4]))
	if count > 16 {
		count = 16
	}
	dirs := make([]DataDirectory, 0, count)
	for i := 0; i < count; i++ {
		off := dirOff + int64(i)*8
		if off+8 > int64(len(data)) {
			break
		}
		name := "reserved"
		if i < len(dataDirectoryNames) {
			name = dataDirectoryNames[i]
		}
		dirs = append(dirs, DataDirectory{
			Name: name,
			RVA:  binary.LittleEndian.Uint32(data[off : off+4]),
			Size: binary.LittleEndian.Uint32(data[off+4 : off+8]),
		})
	}
	return &DirectoryResult{Success: true, Directories: dirs}
}

func readCString(data []byte, offset int) string {
	if offset < 0 || offset >= len(data) {
		return ""
	}
	end := offset
	for end < len(data) && data[end] != 0 {
		end++
	}
	return string(data[offset:end])
}

// BinaryInfo parses import and export tables
func (a *App) BinaryInfo(filePath string) *BinaryInfo {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &BinaryInfo{Error: "Failed to read file"}
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	opt := pe + 24
	if pe < 64 || opt+112 > int64(len(data)) {
		return &BinaryInfo{Error: "Invalid PE"}
	}
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	countOff, dirOff := opt+92, opt+96
	if magic == 0x20b {
		countOff, dirOff = opt+108, opt+112
	}
	count := int(binary.LittleEndian.Uint32(data[countOff : countOff+4]))
	if count < 2 || dirOff+16 > int64(len(data)) {
		return &BinaryInfo{Success: true}
	}
	resolve := func(rva uint32) (int, bool) {
		sections, err := readSections(data)
		if err != nil {
			return 0, false
		}
		for _, s := range sections {
			size := s.VirtualSize
			if s.RawSize > size {
				size = s.RawSize
			}
			if rva >= s.VirtualAddress && rva < s.VirtualAddress+size {
				off := int64(s.RawOffset) + int64(rva-s.VirtualAddress)
				return int(off), off < int64(len(data))
			}
		}
		return int(rva), int(rva) < len(data)
	}

	info := &BinaryInfo{Success: true}

	// Imports (directory 1)
	importRVA := binary.LittleEndian.Uint32(data[dirOff+8 : dirOff+12])
	if off, ok := resolve(importRVA); ok && off+20 <= len(data) {
		for pos := off; pos+20 <= len(data); pos += 20 {
			nameRVA := binary.LittleEndian.Uint32(data[pos+12 : pos+16])
			thunkRVA := binary.LittleEndian.Uint32(data[pos : pos+4])
			if nameRVA == 0 && thunkRVA == 0 {
				break
			}
			dll := ""
			if nameOff, ok := resolve(nameRVA); ok {
				dll = readCString(data, nameOff)
			}
			entry := ImportInfo{DLL: dll, Functions: []string{}}
			if thunkOff, ok := resolve(thunkRVA); ok {
				step := 4
				if magic == 0x20b {
					step = 8
				}
				for p := thunkOff; p+step <= len(data); p += step {
					var value uint64
					if step == 4 {
						value = uint64(binary.LittleEndian.Uint32(data[p : p+4]))
					} else {
						value = binary.LittleEndian.Uint64(data[p : p+8])
					}
					if value == 0 {
						break
					}
					if value&0x80000000 == 0 && step == 4 {
						if nameOff, ok := resolve(uint32(value)); ok && nameOff+2 <= len(data) {
							entry.Functions = append(entry.Functions, readCString(data, nameOff+2))
						}
					} else if value&0x8000000000000000 == 0 && step == 8 {
						if nameOff, ok := resolve(uint32(value)); ok && nameOff+2 <= len(data) {
							entry.Functions = append(entry.Functions, readCString(data, nameOff+2))
						}
					}
					if len(entry.Functions) > 256 {
						break
					}
				}
			}
			if dll != "" {
				info.Imports = append(info.Imports, entry)
			}
		}
	}

	// Exports (directory 0)
	exportRVA := binary.LittleEndian.Uint32(data[dirOff : dirOff+4])
	if off, ok := resolve(exportRVA); ok && off+40 <= len(data) {
		base := binary.LittleEndian.Uint32(data[off+16 : off+20])
		numNames := int(binary.LittleEndian.Uint32(data[off+24 : off+28]))
		funcsRVA := binary.LittleEndian.Uint32(data[off+28 : off+32])
		namesRVA := binary.LittleEndian.Uint32(data[off+32 : off+36])
		ordsRVA := binary.LittleEndian.Uint32(data[off+36 : off+40])
		if namesOff, ok := resolve(namesRVA); ok {
			for i := 0; i < numNames && i < 512; i++ {
				p := namesOff + i*4
				if p+4 > len(data) {
					break
				}
				nameOff, ok := resolve(binary.LittleEndian.Uint32(data[p : p+4]))
				if !ok {
					continue
				}
				ordinal := base
				if ordOff, ok := resolve(ordsRVA + uint32(i*2)); ok && ordOff+2 <= len(data) {
					ordinal = base + uint32(binary.LittleEndian.Uint16(data[ordOff:ordOff+2]))
				}
				functionRVA := uint32(0)
				if funcsOff, ok := resolve(funcsRVA + uint32(i*4)); ok && funcsOff+4 <= len(data) {
					functionRVA = binary.LittleEndian.Uint32(data[funcsOff : funcsOff+4])
				}
				info.Exports = append(info.Exports, ExportInfo{
					Name:     readCString(data, nameOff),
					Ordinal:  ordinal,
					Function: fmt.Sprintf("0x%x", functionRVA),
				})
			}
		}
	}
	return info
}

// FindCodeCaves locates long padding runs inside executable sections
func (a *App) FindCodeCaves(filePath string, minSize int) *CodeCaveResult {
	if minSize < 8 {
		minSize = 32
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &CodeCaveResult{Error: "Failed to read file"}
	}
	sections, err := readSections(data)
	if err != nil {
		return &CodeCaveResult{Error: err.Error()}
	}
	caves := make([]CodeCave, 0)
	for _, sec := range sections {
		if !sec.Executable || sec.RawSize == 0 {
			continue
		}
		start, end := int(sec.RawOffset), int(sec.RawOffset+sec.RawSize)
		if end > len(data) {
			end = len(data)
		}
		for i := start; i < end; {
			fill := data[i]
			if fill != 0x00 && fill != 0xCC && fill != 0x90 {
				i++
				continue
			}
			j := i
			for j < end && data[j] == fill {
				j++
			}
			if j-i >= minSize {
				caves = append(caves, CodeCave{
					FileOffset: fmt.Sprintf("0x%x", i),
					RVA:        fmt.Sprintf("0x%x", uint64(sec.VirtualAddress)+uint64(i-start)),
					Size:       j - i,
					Section:    sec.Name,
					Fill:       fmt.Sprintf("0x%02x", fill),
				})
			}
			i = j
		}
	}
	return &CodeCaveResult{Success: true, Caves: caves, Count: len(caves)}
}

// ApplyPatchRVA patches by RVA after mapping it through the section table
func (a *App) ApplyPatchRVA(filePath string, rvaValue string, bytesValue string, expect string) *PatchResult {
	mapped := a.RVAFileOffset(filePath, rvaValue)
	if !mapped.Success {
		return &PatchResult{Success: false, Message: mapped.Error}
	}
	if strings.TrimSpace(expect) != "" {
		preview := a.PreviewPatch(filePath, mapped.FileOffset, bytesValue)
		if !preview.Success {
			return &PatchResult{Success: false, Message: preview.Error}
		}
		expected, err := parseHexBytes(expect)
		if err != nil || fmt.Sprintf("%x", expected) != preview.Original {
			return &PatchResult{Success: false, Message: "Expected bytes mismatch at RVA " + rvaValue}
		}
	}
	return a.ApplyPatch(filePath, mapped.FileOffset, bytesValue)
}

// historyPath returns the snapshot path for a patch sequence number
func historyPath(filePath string, seq int) (string, error) {
	base, err := backupPath(filePath)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s.%d.bak", base, seq), nil
}

// snapshotHistory saves the current file image before a patch
func snapshotHistory(filePath string, data []byte) error {
	for seq := 1; seq < 10000; seq++ {
		path, err := historyPath(filePath, seq)
		if err != nil {
			return err
		}
		if _, err := os.Stat(path); err == nil {
			continue
		}
		return atomicWrite(path, data, 0o600)
	}
	return fmt.Errorf("history limit reached")
}

// PatchHistory lists stored pre-patch snapshots
func (a *App) PatchHistory(filePath string) *HistoryResult {
	entries := make([]HistoryEntry, 0)
	for seq := 1; seq < 10000; seq++ {
		path, err := historyPath(filePath, seq)
		if err != nil {
			break
		}
		info, err := os.Stat(path)
		if err != nil {
			break
		}
		data, err := os.ReadFile(path)
		if err != nil {
			break
		}
		entries = append(entries, HistoryEntry{
			Sequence: seq,
			Hash:     sha256Bytes(data),
			Size:     info.Size(),
		})
	}
	return &HistoryResult{Success: true, Entries: entries}
}

// UndoLast restores the most recent pre-patch snapshot
func (a *App) UndoLast(filePath string) *RollbackResult {
	entries := a.PatchHistory(filePath)
	if !entries.Success || len(entries.Entries) == 0 {
		return &RollbackResult{Error: "No undo history available"}
	}
	last := entries.Entries[len(entries.Entries)-1].Sequence
	path, err := historyPath(filePath, last)
	if err != nil {
		return &RollbackResult{Error: "Failed to resolve history"}
	}
	image, err := os.ReadFile(path)
	if err != nil {
		return &RollbackResult{Error: "Failed to read history"}
	}
	info, err := os.Stat(filePath)
	mode := os.FileMode(0o600)
	if err == nil {
		mode = info.Mode().Perm()
	}
	if err := atomicWrite(filePath, image, mode); err != nil {
		return &RollbackResult{Error: "Failed to undo: " + err.Error()}
	}
	_ = os.Remove(path)
	a.mcp.Log("ui", "undo_last", filePath, true)
	return &RollbackResult{Error: ""}
}

// SavePatchProject persists a reusable patch plan
func (a *App) SavePatchProject(filePath string, name string, opsJSON string) *ProjectResult {
	if name == "" {
		name = fmt.Sprintf("project-%d", time.Now().Unix())
	}
	if strings.ContainsAny(name, "\\/:*?\"<>|") {
		return &ProjectResult{Error: "Invalid project name"}
	}
	var ops []PatchOp
	if err := json.Unmarshal([]byte(opsJSON), &ops); err != nil {
		return &ProjectResult{Error: "Invalid patch plan: " + err.Error()}
	}
	dir := filepath.Join(filepath.Dir(mustBackupDir()), "projects")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return &ProjectResult{Error: "Failed to create project directory"}
	}
	target := a.LoadTarget(filePath)
	project := map[string]interface{}{
		"name":    name,
		"target":  filePath,
		"hash":    target.SHA256,
		"ops":     ops,
		"created": time.Now().UTC().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(project, "", "  ")
	if err != nil {
		return &ProjectResult{Error: "Failed to serialize project"}
	}
	path := filepath.Join(dir, name+".json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return &ProjectResult{Error: "Failed to save project"}
	}
	return &ProjectResult{Success: true, Path: path}
}

// ListPatchProjects returns saved patch plans
func (a *App) ListPatchProjects() []string {
	dir := filepath.Join(filepath.Dir(mustBackupDir()), "projects")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".json") {
			out = append(out, entry.Name())
		}
	}
	return out
}

func mustBackupDir() string {
	dir, err := backupDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "ModerPlus", "backups")
	}
	return dir
}

// FindPatternInSection limits wildcard signature scanning to one named section
func (a *App) FindPatternInSection(filePath string, patternValue string, sectionName string) *PatternResult {
	tokens, err := parsePattern(patternValue)
	if err != nil {
		return &PatternResult{Error: err.Error()}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatternResult{Error: "Failed to read file"}
	}
	sections, err := readSections(data)
	if err != nil {
		return &PatternResult{Error: err.Error()}
	}
	start, end := 0, len(data)
	for _, sec := range sections {
		if strings.EqualFold(sec.Name, sectionName) {
			start = int(sec.RawOffset)
			end = start + int(sec.RawSize)
			if end > len(data) {
				end = len(data)
			}
			break
		}
	}
	matches := make([]PatternMatch, 0)
	for i := start; i+len(tokens) <= end; i++ {
		found := true
		for j, token := range tokens {
			if token >= 0 && int(data[i+j]) != token {
				found = false
				break
			}
		}
		if found {
			matches = append(matches, PatternMatch{
				Offset:     int64(i),
				FileOffset: fmt.Sprintf("0x%x", i),
				Bytes:      fmt.Sprintf("%x", data[i:i+len(tokens)]),
			})
		}
	}
	return &PatternResult{Success: true, Pattern: patternValue, Matches: matches, Count: len(matches)}
}

// FindStringInSection limits text scanning to one named section
func (a *App) FindStringInSection(filePath string, query string, sectionName string) *StringResultEx {
	if query == "" {
		return &StringResultEx{Error: "Empty query"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &StringResultEx{Error: "Failed to read file"}
	}
	sections, err := readSections(data)
	if err != nil {
		return &StringResultEx{Error: err.Error()}
	}
	start, end := 0, len(data)
	for _, sec := range sections {
		if strings.EqualFold(sec.Name, sectionName) {
			start = int(sec.RawOffset)
			end = start + int(sec.RawSize)
			if end > len(data) {
				end = len(data)
			}
			break
		}
	}
	window := data[start:end]
	matches := make([]StringMatch, 0)
	ascii := []byte(query)
	for i := 0; i+len(ascii) <= len(window); i++ {
		if string(window[i:i+len(ascii)]) == query {
			matches = append(matches, StringMatch{Offset: int64(start + i), Encoding: "ascii", Text: query})
		}
	}
	wide := []byte{}
	for _, r := range []rune(query) {
		wide = append(wide, byte(r), byte(r>>8))
	}
	for i := 0; i+len(wide) <= len(window); i++ {
		if string(window[i:i+len(wide)]) == string(wide) {
			matches = append(matches, StringMatch{Offset: int64(start + i), Encoding: "utf16le", Text: query})
		}
	}
	return &StringResultEx{Success: true, Query: query, Matches: matches, Count: len(matches)}
}
