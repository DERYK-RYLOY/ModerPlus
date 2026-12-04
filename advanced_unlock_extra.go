package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

// CallSite is one call/jmp site referencing an API
type CallSite struct {
	Offset string `json:"offset"`
	RVA    string `json:"rva"`
	Kind   string `json:"kind"`
	Length int    `json:"length"`
}

// CallSiteResult holds located call sites
type CallSiteResult struct {
	Success bool       `json:"success"`
	API     string     `json:"api"`
	Sites   []CallSite `json:"sites"`
	Count   int        `json:"count"`
	Error   string     `json:"error"`
}

// ListCallSites locates call/jmp sites referencing a named API
func (a *App) ListCallSites(filePath string, apiName string) *CallSiteResult {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &CallSiteResult{Error: "Failed to read file"}
	}
	iat, ok := iatVAForAPI(data, apiName)
	if !ok {
		return &CallSiteResult{Error: "API not found in imports", API: apiName}
	}
	imageBase := imageBaseOf(data)
	rawSites := findCallSites(data, iat, imageBase)
	rawSites = append(rawSites, findCallSites(data, iat+uint32(imageBase), imageBase)...)
	seen := make(map[int64]bool)
	sites := make([]CallSite, 0)
	for _, site := range rawSites {
		if seen[site] {
			continue
		}
		seen[site] = true
		kind, length := "call", 5
		if data[site] == 0xFF {
			kind, length = "jmp/indirect", 6
		}
		sites = append(sites, CallSite{
			Offset: fmt.Sprintf("0x%x", site), RVA: fileOffsetToRVA(data, site),
			Kind: kind, Length: length,
		})
	}
	return &CallSiteResult{Success: true, API: apiName, Sites: sites, Count: len(sites)}
}

// conditional jump opcodes
func isConditionalJump(op byte) bool {
	return (op >= 0x70 && op <= 0x7F) || op == 0xE3
}
func invertJump(op byte) byte {
	// short jcc pairs differ by XOR 1
	if op >= 0x70 && op <= 0x7F {
		return op ^ 0x01
	}
	return op
}

// InvertBranch inverts a conditional jump at an offset (or no-ops it if requested)
func (a *App) InvertBranch(filePath string, offsetValue string) *PatchResult {
	offset, err := parseAddress(offsetValue)
	if err != nil {
		return &PatchResult{Success: false, Message: "Invalid offset"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to read file"}
	}
	if int(offset) >= len(data) {
		return &PatchResult{Success: false, Message: "Offset out of range"}
	}
	op := data[offset]
	if data[offset] == 0x0F && int(offset)+1 < len(data) && data[offset+1] >= 0x80 && data[offset+1] <= 0x8F {
		// near jcc: invert second byte
		newOp := data[offset+1] ^ 0x01
		return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", offset+1), fmt.Sprintf("%02x", newOp))
	}
	if !isConditionalJump(op) {
		return &PatchResult{Success: false, Message: "Not a conditional branch"}
	}
	return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", offset), fmt.Sprintf("%02x", invertJump(op)))
}

// NopCall replaces a call instruction with NOPs (length-preserving)
func (a *App) NopCall(filePath string, offsetValue string) *PatchResult {
	offset, err := parseAddress(offsetValue)
	if err != nil {
		return &PatchResult{Success: false, Message: "Invalid offset"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to read file"}
	}
	if int(offset) >= len(data) {
		return &PatchResult{Success: false, Message: "Offset out of range"}
	}
	length := callLength(data, int(offset))
	if length < 1 {
		return &PatchResult{Success: false, Message: "Not a call instruction"}
	}
	return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", offset), strings.Repeat("90", length))
}

func callLength(data []byte, offset int) int {
	if offset >= len(data) {
		return 0
	}
	switch data[offset] {
	case 0xE8:
		return 5
	case 0x9A:
		return 7
	case 0xFF:
		if offset+1 < len(data) && (data[offset+1] == 0x15 || data[offset+1] == 0x25) {
			return 6
		}
		return 2
	}
	return 0
}

// ForceReturn replaces an instruction at offset with `mov eax,value; ret`
func (a *App) ForceReturn(filePath string, offsetValue string, value int) *PatchResult {
	offset, err := parseAddress(offsetValue)
	if err != nil {
		return &PatchResult{Success: false, Message: "Invalid offset"}
	}
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PatchResult{Success: false, Message: "Failed to read file"}
	}
	if int(offset) >= len(data) {
		return &PatchResult{Success: false, Message: "Offset out of range"}
	}
	stub := []byte{0xB8, 0, 0, 0, 0, 0xC3}
	binary.LittleEndian.PutUint32(stub[1:5], uint32(value))
	if int(offset)+6 > len(data) {
		return &PatchResult{Success: false, Message: "Not enough room"}
	}
	return a.ApplyPatch(filePath, fmt.Sprintf("0x%x", offset), hexEncodeBytes(stub))
}

// ForceReturnTrue convenience
func (a *App) ForceReturnTrue(filePath string, offsetValue string) *PatchResult {
	return a.ForceReturn(filePath, offsetValue, 1)
}

// ForceReturnFalse convenience
func (a *App) ForceReturnFalse(filePath string, offsetValue string) *PatchResult {
	return a.ForceReturn(filePath, offsetValue, 0)
}

// RemoveDebugInfo strips debug directory + PDB reference + checksum
func (a *App) RemoveDebugInfo(filePath string) *ModProjectResult {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &ModProjectResult{Error: "Failed to read file"}
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	working := append([]byte(nil), data...)

	pe := int64(binary.LittleEndian.Uint32(working[60:64]))
	opt := pe + 24
	magic := binary.LittleEndian.Uint16(working[opt : opt+2])
	countOff, dirOff := opt+92, opt+96
	if magic == 0x20b {
		countOff, dirOff = opt+108, opt+112
	}
	_ = countOff
	// Debug directory is index 6; clear it
	if dirOff+8*7 <= int64(len(working)) {
		for i := 0; i < 8; i++ {
			working[dirOff+6*8+int64(i)] = 0
		}
	}
	// Do not clear PE CheckSum; preserve original value to avoid integrity checks breaking features
	// Blank PDB path strings
	for i := 0; i+4 <= len(working); i++ {
		if strings.HasSuffix(strings.ToLower(readCString(working, i)), ".pdb") {
			end := i
			for end < len(working) && working[end] != 0 {
				working[end] = 0
				end++
			}
		}
	}
	if err := snapshotHistory(filePath, data); err != nil {
		return &ModProjectResult{Error: "Failed to save restore point"}
	}
	if err := atomicWrite(filePath, working, info.Mode().Perm()); err != nil {
		return &ModProjectResult{Error: err.Error()}
	}
	a.mcp.Log("ui", "remove_debug_info", filePath, true)
	return &ModProjectResult{Success: true, Path: filePath, Message: "Debug info stripped"}
}

// NopKnownAds removes calls to known ad/telemetry APIs by NOP-ing call sites
func (a *App) NopKnownAds(filePath string, apply bool) *AdvancedPatchPlan {
	apis := []string{"ShowAds", "RequestAd", "LoadAd", "ShowBannerAd", "Track", "Analytics", "Telemetry", "ShouldShowAds"}
	ops := make([]PatchOp, 0)
	findings := make([]AdvancedFinding, 0)
	for _, api := range apis {
		sites := a.ListCallSites(filePath, api)
		if !sites.Success {
			continue
		}
		for _, site := range sites.Sites {
			ops = append(ops, PatchOp{Offset: site.Offset, Bytes: strings.Repeat("90", site.Length)})
			findings = append(findings, AdvancedFinding{Category: "ads", Evidence: api, Kind: "call-site", FileOffset: site.Offset, Patch: "nop", Length: site.Length})
		}
	}
	plan := &AdvancedPatchPlan{Success: true, Mode: "no-ads", Ops: ops, Findings: findings, Rollback: true}
	if apply && len(ops) > 0 {
		_ = ops
	}
	return plan
}
