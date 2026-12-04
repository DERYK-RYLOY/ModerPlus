package main

import (
	"encoding/json"
	"strings"
)

// PresetInfo describes a reversible modding preset
type PresetInfo struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Outcome     string `json:"outcome"`
}

// PresetResult is the result of applying a preset
type PresetResult struct {
	Success      bool          `json:"success"`
	Preset       string        `json:"preset"`
	Findings     []GateFinding `json:"findings"`
	PatchPlan    []PatchOp     `json:"patch_plan"`
	Applied      bool          `json:"applied"`
	PatchedBytes int           `json:"patched_bytes"`
	NewHash      string        `json:"new_hash"`
	Fingerprint  string        `json:"fingerprint"`
	Rollback     bool          `json:"rollback_available"`
	Note         string        `json:"note"`
	Error        string        `json:"error"`
}

var presets = []PresetInfo{
	{Name: "no-bloat", Description: "Find bloat; blank ads/telemetry/trial-limit strings (reversible)", Outcome: "No bloat"},
	{Name: "no-ads", Description: "Find ad-related strings; blank them (reversible)", Outcome: "No bloat"},
	{Name: "no-telemetry", Description: "Find telemetry/usage-statistics strings; blank them (reversible)", Outcome: "No bloat"},
	{Name: "strip-trial", Description: "Find trial/expiry markers; blank them (reversible)", Outcome: "Trial limitations removed"},
	{Name: "strip-version", Description: "Find version markers; blank them (reversible)", Outcome: "Stripped version"},
	{Name: "pro-unlocked", Description: "Find pro/premium gate markers; report patchable points (inspect-and-patch)", Outcome: "Pro features unlocked"},
	{Name: "made-free", Description: "Find registration/license barrier markers; report patchable points", Outcome: "Made free"},
	{Name: "license-unlocked", Description: "Find license/activation barriers; report patchable points", Outcome: "Registration/license barriers removed"},
	{Name: "faster", Description: "Find bloat/telemetry overhead markers; reversible blanking", Outcome: "Faster, bloat removed"},
}

func presetCategories(name string) map[string]bool {
	switch name {
	case "no-bloat":
		return map[string]bool{"ads": true, "telemetry": true, "trial": true, "pro": true}
	case "no-ads":
		return map[string]bool{"ads": true}
	case "no-telemetry":
		return map[string]bool{"telemetry": true}
	case "strip-trial":
		return map[string]bool{"trial": true, "expiry": true}
	case "strip-version":
		return map[string]bool{"pro": true}
	case "pro-unlocked":
		return map[string]bool{"pro": true, "unlock": true, "feature": true}
	case "made-free":
		return map[string]bool{"purchase": true, "registration": true}
	case "license-unlocked":
		return map[string]bool{"license": true, "activation": true, "registration": true, "key": true, "check": true, "gate-api": true, "imported-gate-api": true}
	case "faster":
		return map[string]bool{"ads": true, "telemetry": true}
	}
	return map[string]bool{}
}

// ListPresets lists available reversible presets
func (a *App) ListPresets() []PresetInfo { return presets }

// ApplyPreset applies a reversible, fingerprint-gated preset
func (a *App) ApplyPreset(filePath string, preset string, apply bool) *PresetResult {
	fail := func(msg string) *PresetResult { return &PresetResult{Error: msg, Preset: preset} }

	found := false
	for _, p := range presets {
		if p.Name == preset {
			found = true
		}
	}
	if !found {
		return fail("Unknown preset: " + preset)
	}

	original, err := fileSHA256(filePath)
	if err != nil {
		return fail("Failed to read target")
	}
	report := a.InspectPurchaseGates(filePath)
	if !report.Success {
		return fail(report.Error)
	}

	categories := presetCategories(preset)
	selected := make([]GateFinding, 0)
	for _, finding := range report.Findings {
		if categories[finding.Category] {
			selected = append(selected, finding)
		}
	}

	// Build reversible patch plan. Safe op: blank out string bytes with NULs for
	// purely informational strings; gate-API points are reported, not auto-patched.
	plan := make([]PatchOp, 0)
	for _, finding := range selected {
		if finding.FileOffset == "" {
			continue
		}
		// Only blank informational string categories, never code gates
		switch finding.Category {
		case "ads", "telemetry", "trial", "expiry":
			length := len(finding.Evidence)
			if length == 0 {
				continue
			}
			plan = append(plan, PatchOp{
				Offset: finding.FileOffset,
				Bytes:  strings.Repeat("00", length),
				Expect: "",
			})
		}
	}

	result := &PresetResult{
		Success:     true,
		Preset:      preset,
		Findings:    selected,
		PatchPlan:   plan,
		Fingerprint: original,
		Rollback:    true,
		Note:        "Inspect-and-patch only. Fingerprint-gated, reversible, audit-logged. No guarantee of runtime effect; gate-API points require manual review.",
	}

	if apply && len(plan) > 0 {
		opsJSON, _ := json.Marshal(plan)
		applied := a.ApplyPatchBatch(filePath, string(opsJSON))
		if !applied.Success {
			result.Error = applied.Message
			result.Success = false
			return result
		}
		result.Applied = true
		result.PatchedBytes = applied.PatchedBytes
		result.NewHash = applied.NewHash
		a.mcp.Log("ui", "apply_preset", preset+" on "+filePath, true)
	}
	return result
}
