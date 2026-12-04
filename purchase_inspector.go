package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"sort"
	"strings"
	"unicode/utf16"
)

// GateFinding is one piece of evidence about a purchase/unlock gate
type GateFinding struct {
	Category   string `json:"category"`
	Evidence   string `json:"evidence"`
	Offset     int64  `json:"offset"`
	FileOffset string `json:"file_offset"`
	RVA        string `json:"rva"`
	Section    string `json:"section"`
	Suggestion string `json:"suggestion"`
}

// PurchaseReport is the result of a purchase-gate inspection
type PurchaseReport struct {
	Success    bool          `json:"success"`
	Findings   []GateFinding `json:"findings"`
	Categories []string      `json:"categories"`
	Error      string        `json:"error"`
}

var gateStrings = []struct {
	category string
	needle   string
}{
	{"license", "license"}, {"license", "licence"}, {"serial", "serial"}, {"serial", "serial number"},
	{"activation", "activate"}, {"activation", "activation"}, {"registration", "register"}, {"registration", "registration"},
	{"registration", "registered"}, {"registration", "not registered"}, {"trial", "trial"}, {"trial", "trial expired"},
	{"trial", "trial expires"}, {"trial", "trial period"}, {"trial", "trial version"}, {"expiry", "expired"},
	{"expiry", "expiration"}, {"expiry", "expires"}, {"expiry", "expiry"}, {"purchase", "purchase"},
	{"purchase", "buy now"}, {"purchase", "order"}, {"purchase", "registration key"}, {"pro", "pro version"},
	{"pro", "pro edition"}, {"pro", "premium"}, {"pro", "full version"}, {"unlock", "unlock"}, {"unlock", "locked"},
	{"unlock", "feature locked"}, {"unlock", "not available in"}, {"ads", "show ads"}, {"ads", "remove ads"},
	{"ads", "ad free"}, {"ads", "advertis"}, {"telemetry", "telemetry"}, {"telemetry", "usage statistics"},
	{"key", "license key"}, {"key", "activation key"}, {"key", "cd key"}, {"key", "keygen"}, {"key", "serial key"},
	{"check", "check license"}, {"check", "verify license"}, {"check", "license check"}, {"check", "hwid"},
	{"check", "machine id"}, {"check", "hardware id"}, {"check", "fingerprint"},
	{"server", "license server"}, {"server", "activation server"}, {"server", "verify with server"},
	{"offline", "offline mode"}, {"feature", "feature flag"}, {"feature", "feature gate"}, {"feature", "hasfeature"},
	{"feature", "ispremium"}, {"feature", "ispaid"}, {"feature", "canaccess"}, {"feature", "hasaccess"},
}

var gateAPIs = []string{
	"CheckLicense", "VerifyLicense", "IsLicensed", "IsRegistered", "IsTrial", "TrialRemainingDays",
	"IsPro", "IsPremium", "IsPaid", "HasLicense", "HasPurchased", "HasFeature", "FeatureEnabled",
	"IsFeatureEnabled", "Unlock", "SetUnlocked", "CanAccess", "HasAccess", "CheckPurchase",
	"VerifyPurchase", "GetLicense", "LicenseStatus", "CheckRegistration", "ValidateSerial",
	"IsSubscriptionActive", "HasSubscription", "ShowAds", "IsAdFree", "RemoveAds", "IsCracked",
	"DetectDebugger", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "AntiTamper",
}

var licensingDLLs = []string{
	"winlicense", "themida", "vmprotect", "securebook", "exeshield", "armadillo", "asprotect",
	"softlock", "hasp", "sentinel", "dongle", "flexlm", "flexnet", "lmgr", "safenet",
}

var licenseRegistryKeys = []string{
	"software\\microsoft\\cryptography", "system\\currentcontrolset\\control\\class",
	"software\\classes\\licenses", "software\\registered", "software\\licensing", "trial",
	"serial", "license", "registration", "activation", "hklm", "hkcu",
}

func gateRVA(data []byte, sections []SectionInfo, offset int64) (string, string) {
	for _, sec := range sections {
		start := int64(sec.RawOffset)
		end := start + int64(sec.RawSize)
		if offset >= start && offset < end {
			rva := sec.VirtualAddress + uint32(offset-start)
			return fmt.Sprintf("0x%x", rva), sec.Name
		}
	}
	return fmt.Sprintf("0x%x", offset), ""
}

func scanStringsBoth(data []byte) []struct {
	text   string
	offset int64
} {
	var out []struct {
		text   string
		offset int64
	}
	// ASCII
	current := strings.Builder{}
	start := int64(0)
	for i, b := range data {
		if b >= 32 && b <= 126 {
			if current.Len() == 0 {
				start = int64(i)
			}
			current.WriteByte(b)
		} else {
			if current.Len() >= 4 {
				out = append(out, struct {
					text   string
					offset int64
				}{current.String(), start})
			}
			current.Reset()
		}
	}
	if current.Len() >= 4 {
		out = append(out, struct {
			text   string
			offset int64
		}{current.String(), start})
	}
	// UTF-16LE
	i := 0
	for i+4 <= len(data) {
		length := 1
		for i+length*2+1 < len(data) && binary.LittleEndian.Uint16(data[i+length*2:i+length*2+2]) >= 32 && length < 128 {
			length++
		}
		if length >= 4 {
			units := make([]uint16, length)
			for j := 0; j < length; j++ {
				units[j] = binary.LittleEndian.Uint16(data[i+j*2 : i+j*2+2])
			}
			out = append(out, struct {
				text   string
				offset int64
			}{string(utf16.Decode(units)), int64(i)})
			i += length * 2
		} else {
			i += 2
		}
	}
	return out
}

// InspectPurchaseGates scans a PE file for purchase/license/unlock gate evidence
func (a *App) InspectPurchaseGates(filePath string) *PurchaseReport {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &PurchaseReport{Error: "Failed to read file"}
	}
	sections, _ := readSections(data)
	stringsList := scanStringsBoth(data)

	findings := make([]GateFinding, 0)
	categorySet := make(map[string]bool)

	// String-based gate evidence
	for _, str := range stringsList {
		lower := strings.ToLower(str.text)
		for _, pattern := range gateStrings {
			if strings.Contains(lower, pattern.needle) {
				rva, section := gateRVA(data, sections, str.offset)
				findings = append(findings, GateFinding{
					Category:   pattern.category,
					Evidence:   str.text,
					Offset:     str.offset,
					FileOffset: fmt.Sprintf("0x%x", str.offset),
					RVA:        rva,
					Section:    section,
					Suggestion: suggestionFor(pattern.category),
				})
				categorySet[pattern.category] = true
				break
			}
		}
	}

	// API/name-based gate evidence
	for _, str := range stringsList {
		for _, api := range gateAPIs {
			if strings.EqualFold(strings.TrimSpace(str.text), api) || strings.Contains(str.text, api) {
				rva, section := gateRVA(data, sections, str.offset)
				findings = append(findings, GateFinding{
					Category:   "gate-api",
					Evidence:   api,
					Offset:     str.offset,
					FileOffset: fmt.Sprintf("0x%x", str.offset),
					RVA:        rva,
					Section:    section,
					Suggestion: "locate callers; force return true (mov eax,1; ret) or patch condition",
				})
				categorySet["gate-api"] = true
				break
			}
		}
		lower := strings.ToLower(str.text)
		for _, dll := range licensingDLLs {
			if strings.Contains(lower, dll) {
				rva, section := gateRVA(data, sections, str.offset)
				findings = append(findings, GateFinding{
					Category:   "licensing-dll",
					Evidence:   str.text,
					Offset:     str.offset,
					FileOffset: fmt.Sprintf("0x%x", str.offset),
					RVA:        rva,
					Section:    section,
					Suggestion: "packed/protected; inspect at runtime, patch imports, or unpack",
				})
				categorySet["licensing-dll"] = true
				break
			}
		}
	}

	// Registry-key gate evidence
	for _, str := range stringsList {
		lower := strings.ToLower(str.text)
		for _, key := range licenseRegistryKeys {
			if strings.Contains(lower, key) {
				rva, section := gateRVA(data, sections, str.offset)
				findings = append(findings, GateFinding{
					Category:   "registry-key",
					Evidence:   str.text,
					Offset:     str.offset,
					FileOffset: fmt.Sprintf("0x%x", str.offset),
					RVA:        rva,
					Section:    section,
					Suggestion: "registry-backed gate; inspect keys, patch check, or pre-populate",
				})
				categorySet["registry-key"] = true
				break
			}
		}
	}

	// Imported licensing/anti-tamper APIs
	info := a.BinaryInfo(filePath)
	if info.Success {
		for _, imp := range info.Imports {
			for _, fn := range imp.Functions {
				for _, api := range gateAPIs {
					if strings.EqualFold(fn, api) || strings.Contains(fn, api) {
						findings = append(findings, GateFinding{
							Category:   "imported-gate-api",
							Evidence:   imp.DLL + "!" + fn,
							Offset:     0,
							FileOffset: "",
							RVA:        "",
							Section:    ".idata",
							Suggestion: "hook or patch the import / return value",
						})
						categorySet["imported-gate-api"] = true
						break
					}
				}
			}
		}
	}

	// De-duplicate by evidence+category, cap output
	sort.Slice(findings, func(i, j int) bool { return findings[i].Offset < findings[j].Offset })
	seen := make(map[string]bool)
	unique := make([]GateFinding, 0, len(findings))
	for _, finding := range findings {
		key := finding.Category + "|" + finding.Evidence + "|" + finding.FileOffset
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, finding)
		if len(unique) >= 500 {
			break
		}
	}
	categories := make([]string, 0, len(categorySet))
	for category := range categorySet {
		categories = append(categories, category)
	}
	sort.Strings(categories)

	return &PurchaseReport{Success: true, Findings: unique, Categories: categories}
}

func suggestionFor(category string) string {
	switch category {
	case "license", "serial", "activation", "registration", "key":
		return "locate validation routine; patch to always succeed"
	case "trial", "expiry":
		return "find expiry check; patch comparison to never expire"
	case "purchase", "pro", "unlock", "feature":
		return "find feature gate; force return true / remove check"
	case "ads", "telemetry":
		return "remove ad/telemetry calls; NOP or stub out"
	case "check":
		return "find hardware/remote check; patch to success"
	default:
		return "inspect context; patch condition reversibly"
	}
}

// SuggestGatePatches produces a ready-to-apply reversible patch plan skeleton
func (a *App) SuggestGatePatches(filePath string) *PurchaseReport {
	report := a.InspectPurchaseGates(filePath)
	return report
}
