package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf16"
)

// sha256Bytes returns the hex SHA256 of a byte slice
func sha256Bytes(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// SectionInfo describes one PE section
type SectionInfo struct {
	Name           string `json:"name"`
	VirtualAddress uint32 `json:"virtual_address"`
	VirtualSize    uint32 `json:"virtual_size"`
	RawOffset      uint32 `json:"raw_offset"`
	RawSize        uint32 `json:"raw_size"`
	Executable     bool   `json:"executable"`
	Writable       bool   `json:"writable"`
}

// SectionList is the result of a section-table query
type SectionList struct {
	Success  bool          `json:"success"`
	Sections []SectionInfo `json:"sections"`
	Error    string        `json:"error"`
}

// RvaResult maps an RVA to a file offset
type RvaResult struct {
	Success    bool   `json:"success"`
	RVA        string `json:"rva"`
	FileOffset string `json:"file_offset"`
	Section    string `json:"section"`
	Error      string `json:"error"`
}

// PatternMatch is one located byte signature
type PatternMatch struct {
	Offset     int64  `json:"offset"`
	FileOffset string `json:"file_offset"`
	Bytes      string `json:"bytes"`
}

// PatternResult holds signature scan results
type PatternResult struct {
	Success bool           `json:"success"`
	Pattern string         `json:"pattern"`
	Matches []PatternMatch `json:"matches"`
	Count   int            `json:"count"`
	Error   string         `json:"error"`
}

// StringMatch is a located text string with its encoding
type StringMatch struct {
	Offset   int64  `json:"offset"`
	Encoding string `json:"encoding"`
	Text     string `json:"text"`
}

// StringResultEx holds text search results
type StringResultEx struct {
	Success bool          `json:"success"`
	Query   string        `json:"query"`
	Matches []StringMatch `json:"matches"`
	Count   int           `json:"count"`
	Error   string        `json:"error"`
}

// PreviewResult describes a prospective patch without writing anything
type PreviewResult struct {
	Success  bool   `json:"success"`
	Offset   int64  `json:"offset"`
	Original string `json:"original"`
	New      string `json:"new"`
	Length   int    `json:"length"`
	Error    string `json:"error"`
}

// PatchOp is one atomic patch step. Expect is optional original-byte gating.
type PatchOp struct {
	Offset string `json:"offset"`
	Bytes  string `json:"bytes"`
	Expect string `json:"expect"`
}

// parseNumber accepts hex ("0x...") or decimal
func parseNumber(value string) (int64, error) {
	text := strings.TrimSpace(value)
	if text == "" {
		return 0, fmt.Errorf("empty number")
	}
	return strconv.ParseInt(text, 0, 64)
}

// readSections parses the PE section table
func readSections(data []byte) ([]SectionInfo, error) {
	if len(data) < 64 || data[0] != 'M' || data[1] != 'Z' {
		return nil, fmt.Errorf("not a PE file")
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	if pe < 64 || pe+24 > int64(len(data)) {
		return nil, fmt.Errorf("bad PE header offset")
	}
	if data[pe] != 'P' || data[pe+1] != 'E' {
		return nil, fmt.Errorf("missing PE signature")
	}
	count := int(binary.LittleEndian.Uint16(data[pe+6 : pe+8]))
	optionalSize := int(binary.LittleEndian.Uint16(data[pe+20 : pe+22]))
	start := pe + 24 + int64(optionalSize)

	sections := make([]SectionInfo, 0, count)
	for i := 0; i < count; i++ {
		off := start + int64(i)*40
		if off+40 > int64(len(data)) {
			break
		}
		rawName := data[off : off+8]
		last := len(rawName) - 1
		for last >= 0 && rawName[last] == 0 {
			last--
		}
		name := string(rawName[:last+1])
		flags := binary.LittleEndian.Uint32(data[off+36 : off+40])
		sections = append(sections, SectionInfo{
			Name:           name,
			VirtualAddress: binary.LittleEndian.Uint32(data[off+12 : off+16]),
			VirtualSize:    binary.LittleEndian.Uint32(data[off+8 : off+12]),
			RawOffset:      binary.LittleEndian.Uint32(data[off+20 : off+24]),
			RawSize:        binary.LittleEndian.Uint32(data[off+16 : off+20]),
			Executable:     flags&0x20000000 != 0,
			Writable:       flags&0x80000000 != 0,
		})
	}
	return sections, nil
}

// ListSections returns the PE section table
func (a *App) ListSections(filePath string) *SectionList {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &SectionList{Error: "Failed to read file"}
	}
	sections, err := readSections(data)
	if err != nil {
		return &SectionList{Error: err.Error()}
	}
	return &SectionList{Success: true, Sections: sections}
}

// RVAFileOffset maps a relative virtual address to a file offset
func (a *App) RVAFileOffset(filePath string, rvaValue string) *RvaResult {
	rva, err := parseNumber(rvaValue)
	if err != nil || rva < 0 {
		return &RvaResult{Error: "Invalid RVA"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &RvaResult{Error: "Failed to read file"}
	}
	sections, err := readSections(data)
	if err != nil {
		return &RvaResult{Error: err.Error()}
	}
	for _, sec := range sections {
		size := sec.VirtualSize
		if sec.RawSize > size {
			size = sec.RawSize
		}
		if uint32(rva) >= sec.VirtualAddress && uint32(rva) < sec.VirtualAddress+size {
			offset := int64(sec.RawOffset) + (rva - int64(sec.VirtualAddress))
			return &RvaResult{
				Success:    true,
				RVA:        fmt.Sprintf("0x%x", rva),
				FileOffset: fmt.Sprintf("0x%x", offset),
				Section:    sec.Name,
			}
		}
	}
	return &RvaResult{Error: "RVA is not inside any section"}
}

// parsePattern parses a hex signature with ?? wildcards (-1)
func parsePattern(pattern string) ([]int, error) {
	var out []int
	for _, part := range strings.FieldsFunc(pattern, func(r rune) bool {
		return r == ' ' || r == ',' || r == '\t'
	}) {
		text := strings.TrimSpace(part)
		if text == "?" || text == "??" {
			out = append(out, -1)
			continue
		}
		text = strings.TrimPrefix(text, "0x")
		text = strings.TrimPrefix(text, "0X")
		b, err := strconv.ParseUint(text, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid signature byte %q", part)
		}
		out = append(out, int(b))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty signature")
	}
	return out, nil
}

// FindPattern locates every occurrence of a wildcard byte signature
func (a *App) FindPattern(filePath string, pattern string) *PatternResult {
	tokens, err := parsePattern(pattern)
	if err != nil {
		return &PatternResult{Error: err.Error()}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatternResult{Error: "Failed to read file"}
	}
	matches := make([]PatternMatch, 0)
	for i := 0; i+len(tokens) <= len(data); i++ {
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
	return &PatternResult{Success: true, Pattern: pattern, Matches: matches, Count: len(matches)}
}

// FindString locates ASCII and UTF-16LE occurrences of a query
func (a *App) FindString(filePath string, query string) *StringResultEx {
	if query == "" {
		return &StringResultEx{Error: "Empty query"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &StringResultEx{Error: "Failed to read file"}
	}
	matches := make([]StringMatch, 0)

	ascii := []byte(query)
	for i := 0; i+len(ascii) <= len(data); i++ {
		if string(data[i:i+len(ascii)]) == query {
			matches = append(matches, StringMatch{Offset: int64(i), Encoding: "ascii", Text: query})
		}
	}

	wide := []byte{}
	for _, r := range utf16.Encode([]rune(query)) {
		wide = append(wide, byte(r), byte(r>>8))
	}
	for i := 0; i+len(wide) <= len(data); i++ {
		if string(data[i:i+len(wide)]) == string(wide) {
			matches = append(matches, StringMatch{Offset: int64(i), Encoding: "utf16le", Text: query})
		}
	}
	return &StringResultEx{Success: true, Query: query, Matches: matches, Count: len(matches)}
}

// PreviewPatch reports the bytes currently at an offset without writing
func (a *App) PreviewPatch(filePath string, offsetValue string, bytesValue string) *PreviewResult {
	offset, err := parseNumber(offsetValue)
	if err != nil || offset < 0 {
		return &PreviewResult{Error: "Invalid offset"}
	}
	newBytes, err := parseHexBytes(bytesValue)
	if err != nil || len(newBytes) == 0 {
		return &PreviewResult{Error: "Invalid bytes"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PreviewResult{Error: "Failed to read file"}
	}
	if offset >= int64(len(data)) || offset+int64(len(newBytes)) > int64(len(data)) {
		return &PreviewResult{Error: "Patch extends beyond file"}
	}
	return &PreviewResult{
		Success:  true,
		Offset:   offset,
		Original: fmt.Sprintf("%x", data[offset:offset+int64(len(newBytes))]),
		New:      fmt.Sprintf("%x", newBytes),
		Length:   len(newBytes),
	}
}

// ApplyPatchBatch applies several validated patches atomically with one backup
func (a *App) ApplyPatchBatch(filePath string, opsJSON string) *PatchResult {
	var ops []PatchOp
	if err := json.Unmarshal([]byte(opsJSON), &ops); err != nil {
		return &PatchResult{Success: false, Message: "Invalid patch plan JSON: " + err.Error()}
	}
	if len(ops) == 0 {
		return &PatchResult{Success: false, Message: "Empty patch plan"}
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to read file"}
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to stat file"}
	}

	type step struct {
		offset int64
		bytes  []byte
	}
	steps := make([]step, 0, len(ops))
	total := 0
	for _, op := range ops {
		offset, err := parseNumber(op.Offset)
		if err != nil || offset < 0 || offset >= int64(len(data)) {
			return &PatchResult{Success: false, Message: "Invalid offset in patch plan: " + op.Offset}
		}
		newBytes, err := parseHexBytes(op.Bytes)
		if err != nil || len(newBytes) == 0 {
			return &PatchResult{Success: false, Message: "Invalid bytes in patch plan"}
		}
		if offset+int64(len(newBytes)) > int64(len(data)) {
			return &PatchResult{Success: false, Message: "Patch plan extends beyond file"}
		}
		if strings.TrimSpace(op.Expect) != "" {
			expected, err := parseHexBytes(op.Expect)
			if err != nil || len(expected) != len(newBytes) {
				return &PatchResult{Success: false, Message: "Invalid expected bytes in patch plan"}
			}
			if string(data[offset:offset+int64(len(expected))]) != string(expected) {
				return &PatchResult{Success: false, Message: "Expected bytes mismatch at " + op.Offset}
			}
		}
		steps = append(steps, step{offset: offset, bytes: newBytes})
		total += len(newBytes)
	}

	backup, err := backupPath(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to resolve backup"}
	}
	if err := snapshotHistory(filePath, data); err != nil {
		return &PatchResult{Success: false, Message: "Failed to save restore point"}
	}
	a.mu.Lock()
	firstPatch := !a.patched[filePath]
	if firstPatch {
		if _, statErr := os.Stat(backup); statErr != nil {
			if err := atomicWrite(backup, data, 0o600); err != nil {
				a.mu.Unlock()
				return &PatchResult{Success: false, Message: "Failed to create backup"}
			}
		}
		a.backup[filePath] = append([]byte(nil), data...)
	}
	a.mu.Unlock()

	patched := append([]byte(nil), data...)
	for _, s := range steps {
		copy(patched[s.offset:s.offset+int64(len(s.bytes))], s.bytes)
	}
	if err := atomicWrite(filePath, patched, info.Mode().Perm()); err != nil {
		return &PatchResult{Success: false, Message: "Failed to write file"}
	}

	a.mu.Lock()
	a.patched[filePath] = true
	a.mu.Unlock()

	sum := sha256Bytes(patched)
	a.mcp.Log("ui", "apply_patch_batch", fmt.Sprintf("%s (%d ops, %d bytes)", filePath, len(ops), total), true)
	return &PatchResult{Success: true, NewHash: sum, Message: "Patch plan applied", PatchedBytes: total}
}
