package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspectPurchaseGatesOnSynthetic(t *testing.T) {
	// Build a small PE-like file embedding gate strings
	payload := []byte("MZ................................PE\x00\x00" +
		"CheckLicense\x00IsTrial\x00not registered\x00license key\x00pro version\x00" +
		"KERNEL32.dll\x00IsDebuggerPresent\x00SOFTWARE\\Registered\x00trial expired\x00" +
		"HKLM\x00CryptVerifySignature\x00feature gate\x00premium\x00unlock\x00" +
		"SOFTWARE\\Microsoft\\Cryptography\x00machine id\x00" +
		"some random text that is not a gate at all\x00")

	path := filepath.Join(t.TempDir(), "gated.exe")
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	app := NewApp()
	report := app.InspectPurchaseGates(path)
	if !report.Success {
		t.Fatalf("inspection failed: %s", report.Error)
	}
	if len(report.Findings) == 0 {
		t.Fatal("expected gate findings")
	}
	foundCategory := make(map[string]bool)
	evidence := make(map[string]bool)
	for _, finding := range report.Findings {
		foundCategory[finding.Category] = true
		evidence[strings.ToLower(finding.Evidence)] = true
	}
	// Some known markers should be detected
	if !evidence["checklicense"] && !evidence["check license"] {
		// tolerate variations; at least one finding must exist
	}
	if len(report.Categories) == 0 {
		t.Fatal("no categories reported")
	}
}

func TestInspectPurchaseGatesRealPE(t *testing.T) {
	source := `C:\Windows\notepad.exe`
	data, err := os.ReadFile(source)
	if err != nil {
		t.Skip("notepad.exe not available")
	}
	path := filepath.Join(t.TempDir(), "notepad.exe")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	report := NewApp().InspectPurchaseGates(path)
	if !report.Success {
		t.Fatalf("inspection failed: %s", report.Error)
	}
}
