package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// StringTableResult is one RT_STRING table block
type StringTableResult struct {
	Success bool              `json:"success"`
	BlockID uint32            `json:"block_id"`
	Strings map[string]string `json:"strings"` // string id (decimal) -> text
	Error   string            `json:"error"`
}

func parseStringTable(raw []byte) map[string]string {
	out := make(map[string]string)
	offset := 0
	for i := 0; i < 16; i++ {
		if offset+2 > len(raw) {
			break
		}
		length := int(binary.LittleEndian.Uint16(raw[offset : offset+2]))
		offset += 2
		if length < 0 || offset+length*2 > len(raw) {
			break
		}
		units := make([]uint16, length)
		for j := 0; j < length; j++ {
			units[j] = binary.LittleEndian.Uint16(raw[offset+j*2 : offset+j*2+2])
		}
		out[fmt.Sprintf("%d", i)] = string(utf16.Decode(units))
		offset += length * 2
	}
	return out
}

func encodeStringTable(stringsByID map[string]string) []byte {
	out := make([]byte, 0, 512)
	for i := 0; i < 16; i++ {
		text := stringsByID[fmt.Sprintf("%d", i)]
		units := utf16.Encode([]rune(text))
		header := make([]byte, 2)
		binary.LittleEndian.PutUint16(header, uint16(len(units)))
		out = append(out, header...)
		for _, unit := range units {
			word := make([]byte, 2)
			binary.LittleEndian.PutUint16(word, unit)
			out = append(out, word...)
		}
	}
	return out
}

func stringBlockName(stringID uint32) uint32  { return stringID/16 + 1 }
func stringBlockIndex(stringID uint32) string { return fmt.Sprintf("%d", stringID%16) }

func readResourceRaw(filePath string, app *App, resourceType string, nameID uint32, nameString string, lang uint32) ([]byte, ResourceEntry, bool) {
	list := app.ListResources(filePath)
	if !list.Success {
		return nil, ResourceEntry{}, false
	}
	data, _ := os.ReadFile(filePath)
	for _, entry := range list.Resources {
		typeMatch := resourceType == "" || strings.EqualFold(entry.TypeName, resourceType) ||
			strings.EqualFold(resourceTypeName(entry.TypeID), resourceType) || resourceType == fmt.Sprintf("%d", entry.TypeID)
		nameMatch := (nameString == "" && nameID == entry.NameID) || strings.EqualFold(entry.NameString, nameString) ||
			(nameString == "" && nameID == 0 && entry.NameString == "") || nameString == entry.NameString
		if !nameMatch && nameID != 0 {
			nameMatch = nameID == entry.NameID
		}
		if typeMatch && nameMatch && (lang == 0 || entry.LangID == lang) {
			start, end := int(entry.FileOffset), int(entry.FileOffset)+int(entry.Size)
			if end <= len(data) {
				return append([]byte(nil), data[start:end]...), entry, true
			}
		}
	}
	return nil, ResourceEntry{}, false
}

// ListStringTable returns the 16 strings of one RT_STRING block
func (a *App) ListStringTable(filePath string, blockID uint32) *StringTableResult {
	raw, _, ok := readResourceRaw(filePath, a, "STRING", blockID, "", 0)
	if !ok {
		return &StringTableResult{Error: "String table block not found"}
	}
	return &StringTableResult{Success: true, BlockID: blockID, Strings: parseStringTable(raw)}
}

// SetStringTableEntry replaces one string in an RT_STRING table
func (a *App) SetStringTableEntry(filePath string, stringID uint32, text string) *ResourceChangeResult {
	blockID := stringBlockName(stringID)
	raw, entry, ok := readResourceRaw(filePath, a, "STRING", blockID, "", 0)
	if !ok {
		return &ResourceChangeResult{Error: "String table block not found"}
	}
	table := parseStringTable(raw)
	table[stringBlockIndex(stringID)] = text
	rebuilt := encodeStringTable(table)
	return a.ReplaceResource(filePath, "STRING", fmt.Sprintf("%d", blockID), entry.LangID, hex.EncodeToString(rebuilt))
}

// GetManifest returns the application manifest XML
func (a *App) GetManifest(filePath string) *ResourceData {
	return a.ReadResource(filePath, "MANIFEST", "", 0)
}

// SetManifest replaces the application manifest XML
func (a *App) SetManifest(filePath string, xml string) *ResourceChangeResult {
	if strings.TrimSpace(xml) == "" {
		return &ResourceChangeResult{Error: "Empty manifest"}
	}
	// Preserve existing name/language when replacing
	list := a.ListResources(filePath)
	var name string
	var nameID uint32
	var lang uint32 = 1033
	if list.Success {
		for _, entry := range list.Resources {
			if strings.EqualFold(resourceTypeName(entry.TypeID), "MANIFEST") || strings.EqualFold(entry.TypeName, "MANIFEST") {
				name, nameID, lang = entry.NameString, entry.NameID, entry.LangID
				break
			}
		}
	}
	identifier := name
	if identifier == "" {
		identifier = fmt.Sprintf("%d", nameID)
	}
	if identifier == "" {
		identifier = "1"
	}
	return a.ReplaceResource(filePath, "MANIFEST", identifier, lang, hex.EncodeToString([]byte(xml)))
}

// SetVersionString updates a VS_VERSIONINFO string value in place when it fits.
func (a *App) SetVersionString(filePath string, key string, value string) *ResourceChangeResult {
	raw, entry, ok := readResourceRaw(filePath, a, "VERSION", 1, "", 0)
	if !ok {
		raw, entry, ok = readResourceRaw(filePath, a, "VERSION", 0, "", 0)
	}
	if !ok {
		return &ResourceChangeResult{Error: "Version resource not found"}
	}
	keyUnits := utf16.Encode([]rune(key))
	valueUnits := utf16.Encode([]rune(value))

	// Locate the key in UTF-16, then its value length field and value slot
	for i := 0; i+2+len(keyUnits)*2+2+2 <= len(raw); i += 4 {
		length := int(binary.LittleEndian.Uint16(raw[i : i+2]))
		if length != len(keyUnits) {
			continue
		}
		match := true
		for j := 0; j < length; j++ {
			if binary.LittleEndian.Uint16(raw[i+2+j*2:i+4+j*2]) != keyUnits[j] {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		valueLenOff := i + 2 + len(keyUnits)*2
		// align to 4
		for valueLenOff%4 != 0 {
			valueLenOff++
		}
		if valueLenOff+2 > len(raw) {
			return &ResourceChangeResult{Error: "Malformed version block"}
		}
		oldValueLen := int(binary.LittleEndian.Uint16(raw[valueLenOff : valueLenOff+2]))
		valueStart := valueLenOff + 2
		if len(valueUnits) > oldValueLen {
			return &ResourceChangeResult{Error: "New value too long; needs full rebuild"}
		}
		// Clear old value slot and write new
		for j := valueStart; j < valueStart+oldValueLen*2 && j < len(raw); j++ {
			raw[j] = 0
		}
		for j := 0; j < len(valueUnits); j++ {
			binary.LittleEndian.PutUint16(raw[valueStart+j*2:valueStart+j*2+2], valueUnits[j])
		}
		binary.LittleEndian.PutUint16(raw[valueLenOff:valueLenOff+2], uint16(len(valueUnits)))

		identifier := entry.NameString
		if identifier == "" {
			identifier = fmt.Sprintf("%d", entry.NameID)
		}
		if identifier == "" {
			identifier = "1"
		}
		return a.ReplaceResource(filePath, "VERSION", identifier, entry.LangID, hex.EncodeToString(raw))
	}
	return &ResourceChangeResult{Error: "Version key not found"}
}

// ReplaceIcon replaces RT_ICON image data for a given icon id
func (a *App) ReplaceIcon(filePath string, iconID uint32, iconFile string) *ResourceChangeResult {
	data, err := os.ReadFile(iconFile)
	if err != nil {
		return &ResourceChangeResult{Error: "Failed to read icon file"}
	}
	list := a.ListResources(filePath)
	if !list.Success {
		return &ResourceChangeResult{Error: list.Error}
	}
	nameID, nameString, lang := iconID, "", uint32(0)
	for _, entry := range list.Resources {
		if resourceTypeName(entry.TypeID) == "ICON" && entry.NameID == iconID {
			lang = entry.LangID
			break
		}
	}
	identifier := nameString
	if identifier == "" {
		identifier = fmt.Sprintf("%d", nameID)
	}
	return a.ReplaceResource(filePath, "ICON", identifier, lang, hex.EncodeToString(data))
}
