package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// AdvancedFinding is a richer #6 finding
type AdvancedFinding struct {
	Category   string `json:"category"`
	Evidence   string `json:"evidence"`
	Offset     int64  `json:"offset"`
	FileOffset string `json:"file_offset"`
	RVA        string `json:"rva"`
	Kind       string `json:"kind"` // call-site | string | import | gate-api
	Patch      string `json:"patch"`
	Length     int    `json:"length"`
}

// AdvancedPatchPlan is an instruction-accurate, reversible patch plan
type AdvancedPatchPlan struct {
	Success      bool              `json:"success"`
	Mode         string            `json:"mode"`
	Findings     []AdvancedFinding `json:"findings"`
	Ops          []PatchOp         `json:"ops"`
	Applied      bool              `json:"applied"`
	PatchedBytes int               `json:"patched_bytes"`
	NewHash      string            `json:"new_hash"`
	Fingerprint  string            `json:"fingerprint"`
	Rollback     bool              `json:"rollback_available"`
	Note         string            `json:"note"`
	Error        string            `json:"error"`
}

// known gate APIs that should be forced true/false
var forceTrueAPIs = []string{
	"IsLicensed", "IsRegistered", "IsPro", "IsPremium", "IsPaid", "HasLicense",
	"CheckLicense", "VerifyLicense", "IsTrial", "IsFeatureEnabled", "FeatureEnabled",
	"HasFeature", "CanAccess", "HasAccess", "HasSubscription", "IsSubscriptionActive",
	"IsAdFree", "HasPurchased", "HasPurchase",
}
var forceFalseAPIs = []string{
	"ShowAds", "ShouldShowAds", "IsCracked", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
	"IsTrialExpired", "IsExpired", "HasExpired",
}

// noisy strings to blank for bloat removal
var bloatMarkers = []string{
	"telemetry", "usage statistics", "advertis", "show ads", "remove ads", "ad free",
	"analytics", "tracking", "crash report", "update check", "check for updates",
}

func textSections(data []byte) []SectionInfo {
	sections, err := readSections(data)
	if err != nil {
		return nil
	}
	out := make([]SectionInfo, 0, len(sections))
	for _, s := range sections {
		if s.Executable || strings.EqualFold(s.Name, ".text") {
			out = append(out, s)
		}
	}
	return out
}

func fileOffsetToRVA(data []byte, offset int64) string {
	for _, s := range func() []SectionInfo { v, _ := readSections(data); return v }() {
		if offset >= int64(s.RawOffset) && offset < int64(s.RawOffset)+int64(s.RawSize) {
			return fmt.Sprintf("0x%x", s.VirtualAddress+uint32(offset-int64(s.RawOffset)))
		}
	}
	return fmt.Sprintf("0x%x", offset)
}

func iatVAForAPI(data []byte, api string) (uint32, bool) {
	// scan import tables for the named API and return its IAT (FirstThunk) VA
	// search raw bytes (no UTF-8 expansion), with bounds checks BEFORE indexing
	needle := []byte(api)
	nameOffset := -1
	from := 0
	for from+len(needle) <= len(data) {
		idx := bytes.Index(data[from:], needle)
		if idx < 0 {
			break
		}
		pos := from + idx
		if pos < len(data) &&
			(pos == 0 || data[pos-1] == 0) &&
			(pos+len(api) < len(data) && data[pos+len(api)] == 0) {
			nameOffset = pos - 2
			if nameOffset < 0 {
				nameOffset = pos
			}
			break
		}
		from = pos + 1
	}
	if nameOffset < 0 {
		return 0, false
	}
	hintRVA := rvaForOffset(data, int64(nameOffset))
	for i := 0; i+4 <= len(data); i++ {
		if binary.LittleEndian.Uint32(data[i:i+4]) == hintRVA {
			return rvaForOffset(data, int64(i)), true
		}
	}
	return 0, false
}

func rvaForOffset(data []byte, offset int64) uint32 {
	for _, s := range func() []SectionInfo { v, _ := readSections(data); return v }() {
		if offset >= int64(s.RawOffset) && offset < int64(s.RawOffset)+int64(s.RawSize) {
			return s.VirtualAddress + uint32(offset-int64(s.RawOffset))
		}
	}
	return uint32(offset)
}

func imageBaseOf(data []byte) uint64 {
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	opt := pe + 24
	if opt+2 > int64(len(data)) {
		return 0
	}
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	if magic == 0x20b {
		return binary.LittleEndian.Uint64(data[opt+24 : opt+32])
	}
	return uint64(binary.LittleEndian.Uint32(data[opt+28 : opt+32]))
}

// findCallSites returns file offsets of E8/FF15/FF25 sites referencing targetVA
func findCallSites(data []byte, targetVA uint32, imageBase uint64) []int64 {
	sections := textSections(data)
	matches := make([]int64, 0)
	for _, s := range sections {
		start, end := int(s.RawOffset), int(s.RawOffset)+int(s.RawSize)
		if end > len(data) {
			end = len(data)
		}
		sectionVA := uint64(imageBase) + uint64(s.VirtualAddress)
		for i := start; i+5 < end; i++ {
			op := data[i]
			if op == 0xE8 { // call rel32
				curVA := sectionVA + uint64(i-start)
				rel := int32(binary.LittleEndian.Uint32(data[i+1 : i+5]))
				dest := uint32(int64(curVA+5) + int64(rel))
				if dest == targetVA {
					matches = append(matches, int64(i))
				}
			}
			if op == 0xFF && i+6 <= end { // FF 15 / FF 25 <disp32>
				mod := data[i+1]
				if mod == 0x15 || mod == 0x25 {
					// 32-bit absolute or RIP-relative IAT reference
					val := binary.LittleEndian.Uint32(data[i+2 : i+6])
					// 32-bit: absolute IAT VA; 64-bit: RIP-relative disp32 -> target IAT VA
					if val == targetVA {
						matches = append(matches, int64(i))
					} else {
						curVA := sectionVA + uint64(i-start)
						dest := uint32(int64(curVA+6) + int64(int32(val)))
						if dest == targetVA {
							matches = append(matches, int64(i))
						}
					}
				}
			}
		}
	}
	return matches
}

// ApplyAdvancedUnlock produces an instruction-accurate reversible patch plan for requirement #6
func (a *App) ApplyAdvancedUnlock(filePath string, mode string, apply bool) *AdvancedPatchPlan {
	fail := func(msg string) *AdvancedPatchPlan { return &AdvancedPatchPlan{Error: msg, Mode: mode} }

	data, err := os.ReadFile(filePath)
	if err != nil {
		return fail("Failed to read file")
	}
	original, err := fileSHA256(filePath)
	if err != nil {
		return fail("Failed to hash target")
	}
	imageBase := imageBaseOf(data)

	findings := make([]AdvancedFinding, 0)
	ops := make([]PatchOp, 0)

	// 1) Gate-API call-site patching: replace call with mov eax,<force>, preserving length
	gateAPIs := append([]string{}, forceTrueAPIs...)
	if mode == "no-ads" || mode == "faster" {
		gateAPIs = append(gateAPIs, forceFalseAPIs...)
	}
	for _, api := range gateAPIs {
		iat, ok := iatVAForAPI(data, api)
		if !ok {
			continue
		}
		sites := findCallSites(data, iat, imageBase)
		// also VA (imageBase + iatRVA)
		sites = append(sites, findCallSites(data, iat+uint32(imageBase), imageBase)...)
		force := byte(1)
		if containsStr(forceFalseAPIs, api) {
			force = 0
		}
		for _, site := range sites {
			// determine call length: E8=5, FF15/FF25=6
			length := 5
			if data[site] == 0xFF {
				length = 6
			}
			patch := make([]byte, length)
			// mov eax, force (5 bytes)
			patch[0] = 0xB8
			patch[1] = force
			if length >= 6 {
				patch[5] = 0x90 // NOP
			}
			// If call length 5, just mov eax,force (no ret; continue to next instr)
			ops = append(ops, PatchOp{Offset: fmt.Sprintf("0x%x", site), Bytes: hexEncodeBytes(patch)})
			findings = append(findings, AdvancedFinding{
				Category: "gate-api", Evidence: api, Offset: site,
				FileOffset: fmt.Sprintf("0x%x", site), RVA: fileOffsetToRVA(data, site),
				Kind: "call-site", Patch: fmt.Sprintf("mov eax,%d", force), Length: length,
			})
		}
	}

	// 2) Bloat stripping for no-bloat/faster/no-ads/no-telemetry
	// SAFE: only blank strings in writable, non-executable, non-import data sections.
	if mode == "no-bloat" || mode == "faster" || mode == "no-ads" || mode == "no-telemetry" || mode == "strip" {
		asciiStrings := scanStringsBoth(data)
		for _, str := range asciiStrings {
			if !safeBlankableString(data, str.offset, len(str.text)) {
				continue
			}
			lower := strings.ToLower(str.text)
			for _, marker := range bloatMarkers {
				if strings.Contains(lower, marker) {
					n := len(str.text)
					ops = append(ops, PatchOp{Offset: fmt.Sprintf("0x%x", str.offset), Bytes: strings.Repeat("00", n)})
					findings = append(findings, AdvancedFinding{
						Category: "bloat", Evidence: str.text, Offset: str.offset,
						FileOffset: fmt.Sprintf("0x%x", str.offset), RVA: fileOffsetToRVA(data, str.offset),
						Kind: "string", Patch: "blank", Length: n,
					})
					break
				}
			}
		}
	}

	// 3) nothing extra; keep instruction-accurate ops only

	// de-dup ops by offset
	seen := make(map[string]bool)
	uniqueOps := make([]PatchOp, 0, len(ops))
	for _, op := range ops {
		if seen[op.Offset] {
			continue
		}
		seen[op.Offset] = true
		uniqueOps = append(uniqueOps, op)
	}

	result := &AdvancedPatchPlan{
		Success:     true,
		Mode:        mode,
		Findings:    findings,
		Ops:         uniqueOps,
		Fingerprint: original,
		Rollback:    true,
		Note:        "Instruction-accurate, reversible, fingerprint-gated. Best-effort; no guarantee of runtime effect without per-target verification.",
	}

	if apply && len(uniqueOps) > 0 {
		opsJSON, _ := json.Marshal(uniqueOps)
		applied := a.ApplyPatchBatch(filePath, string(opsJSON))
		if !applied.Success {
			result.Error = applied.Message
			result.Success = false
			return result
		}
		result.Applied = true
		result.PatchedBytes = applied.PatchedBytes
		result.NewHash = applied.NewHash
		a.mcp.Log("ui", "advanced_unlock", mode+" on "+filePath, true)
	}
	return result
}

func containsStr(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(item, value) {
			return true
		}
	}
	return false
}

// safeBlankableString reports whether a string can be safely zeroed without
// touching PE headers, section tables, imports, executable code, or resources.
func safeBlankableString(data []byte, offset int64, length int) bool {
	if length <= 0 || offset < 0 || offset+int64(length) > int64(len(data)) {
		return false
	}
	sections, err := readSections(data)
	if err != nil || len(sections) == 0 {
		return false
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	optionalSize := int64(binary.LittleEndian.Uint16(data[pe+20 : pe+22]))
	headersSize := pe + 24 + optionalSize + int64(len(sections))*40
	if offset < headersSize {
		return false
	}
	for _, sec := range sections {
		start := int64(sec.RawOffset)
		end := start + int64(sec.RawSize)
		if offset >= start && offset+int64(length) <= end {
			name := strings.ToLower(sec.Name)
			if sec.Executable || name == ".text" || name == ".idata" ||
				name == ".rsrc" || name == ".reloc" || strings.Contains(name, "idata") {
				return false
			}
			if sec.Writable || name == ".rdata" || name == ".data" {
				return !isKnownImportName(data, offset, length)
			}
		}
	}
	return false
}

func isKnownImportName(data []byte, offset int64, length int) bool {
	if offset < 0 || offset+int64(length) > int64(len(data)) {
		return false
	}
	candidate := string(data[offset : offset+int64(length)])
	return containsStr(append(append([]string{}, forceTrueAPIs...), forceFalseAPIs...), candidate)
}
