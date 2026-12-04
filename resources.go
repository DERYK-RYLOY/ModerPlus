package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// ResourceEntry describes one leaf resource
type ResourceEntry struct {
	TypeID     uint32 `json:"type_id"`
	TypeName   string `json:"type_name"`
	NameID     uint32 `json:"name_id"`
	NameString string `json:"name_string"`
	LangID     uint32 `json:"language_id"`
	LangName   string `json:"language_name"`
	RVA        uint32 `json:"rva"`
	Size       uint32 `json:"size"`
	FileOffset int64  `json:"file_offset"`
	CodePage   uint32 `json:"code_page"`
	SHA256     string `json:"sha256"`
}

// ResourceList is the result of a resource enumeration
type ResourceList struct {
	Success   bool            `json:"success"`
	Resources []ResourceEntry `json:"resources"`
	Error     string          `json:"error"`
}

// ResourceData is the result of reading one resource
type ResourceData struct {
	Success bool   `json:"success"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Lang    uint32 `json:"language"`
	Size    int    `json:"size"`
	DataHex string `json:"data_hex"`
	Error   string `json:"error"`
}

// ResourceChangeResult is the result of a resource mutation
type ResourceChangeResult struct {
	Success  bool   `json:"success"`
	Message  string `json:"message"`
	NewHash  string `json:"new_hash"`
	Resource string `json:"resource"`
	Error    string `json:"error"`
}

var resourceTypeNames = map[uint32]string{
	1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG", 6: "STRING",
	7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR", 10: "RCDATA", 11: "MESSAGETABLE",
	12: "GROUP_CURSOR", 14: "GROUP_ICON", 16: "VERSION", 17: "DLGINCLUDE",
	19: "PLUGPLAY", 20: "VXD", 21: "ANICURSOR", 22: "ANIICON", 23: "HTML",
	24: "MANIFEST",
}

func resourceTypeName(id uint32) string {
	if name, ok := resourceTypeNames[id]; ok {
		return name
	}
	if id > 0 && id < 0x80000000 {
		return fmt.Sprintf("TYPE_%d", id)
	}
	return ""
}

// resourceLocation returns the .rsrc data directory and section info
func resourceLocation(data []byte) (rva uint32, size uint32, sec SectionInfo, sectionOffset int64, ok bool) {
	sections, err := readSections(data)
	if err != nil || len(sections) == 0 {
		return 0, 0, SectionInfo{}, 0, false
	}
	pe := int64(binary.LittleEndian.Uint32(data[60:64]))
	opt := pe + 24
	magic := binary.LittleEndian.Uint16(data[opt : opt+2])
	dirOff := opt + 96
	if magic == 0x20b {
		dirOff = opt + 112
	}
	if dirOff+8*3 > int64(len(data)) {
		return 0, 0, SectionInfo{}, 0, false
	}
	rva = binary.LittleEndian.Uint32(data[dirOff+16 : dirOff+20])
	size = binary.LittleEndian.Uint32(data[dirOff+20 : dirOff+24])
	if rva == 0 {
		return 0, 0, SectionInfo{}, 0, false
	}

	// Locate the section containing the directory and its header offset
	count := int(binary.LittleEndian.Uint16(data[pe+6 : pe+8]))
	optionalSize := int(binary.LittleEndian.Uint16(data[pe+20 : pe+22]))
	secStart := opt + int64(optionalSize)
	for i := 0; i < count; i++ {
		off := secStart + int64(i)*40
		if off+40 > int64(len(data)) {
			break
		}
		va := binary.LittleEndian.Uint32(data[off+12 : off+16])
		vs := binary.LittleEndian.Uint32(data[off+8 : off+12])
		rs := binary.LittleEndian.Uint32(data[off+16 : off+20])
		span := vs
		if rs > span {
			span = rs
		}
		if rva >= va && rva < va+span {
			nameRaw := data[off : off+8]
			last := len(nameRaw) - 1
			for last >= 0 && nameRaw[last] == 0 {
				last--
			}
			sec = SectionInfo{
				Name:           string(nameRaw[:last+1]),
				VirtualAddress: va,
				VirtualSize:    vs,
				RawOffset:      binary.LittleEndian.Uint32(data[off+20 : off+24]),
				RawSize:        rs,
			}
			return rva, size, sec, off, true
		}
	}
	return rva, size, SectionInfo{}, 0, false
}

func rvaToOffset(data []byte, rva uint32) (int64, bool) {
	sections, err := readSections(data)
	if err != nil {
		return 0, false
	}
	for _, sec := range sections {
		span := sec.VirtualSize
		if sec.RawSize > span {
			span = sec.RawSize
		}
		if rva >= sec.VirtualAddress && rva < sec.VirtualAddress+span {
			offset := int64(sec.RawOffset) + int64(rva-sec.VirtualAddress)
			return offset, offset < int64(len(data))
		}
	}
	return int64(rva), int64(rva) < int64(len(data))
}

func resourceString(data []byte, base int, rel uint32) string {
	off := base + int(rel&0x7fffffff)
	if off+2 > len(data) {
		return ""
	}
	count := int(binary.LittleEndian.Uint16(data[off : off+2]))
	if count > 512 || off+2+count*2 > len(data) {
		return ""
	}
	units := make([]uint16, count)
	for i := 0; i < count; i++ {
		units[i] = binary.LittleEndian.Uint16(data[off+2+i*2 : off+4+i*2])
	}
	return string(utf16.Decode(units))
}

// parseResourceTree walks the 3-level PE resource directory
func parseResourceTree(data []byte, base int, dirOffset int, depth int, typeID uint32, typeName string, nameID uint32, nameString string, out *[]ResourceEntry) {
	if dirOffset+16 > len(data) {
		return
	}
	named := int(binary.LittleEndian.Uint16(data[dirOffset+12 : dirOffset+14]))
	ids := int(binary.LittleEndian.Uint16(data[dirOffset+14 : dirOffset+16]))
	total := named + ids
	if total > 4096 || dirOffset+16+total*8 > len(data) {
		return
	}
	for i := 0; i < total; i++ {
		entryOff := dirOffset + 16 + i*8
		nameValue := binary.LittleEndian.Uint32(data[entryOff : entryOff+4])
		target := binary.LittleEndian.Uint32(data[entryOff+4 : entryOff+8])
		isNamed := nameValue&0x80000000 != 0
		id := nameValue
		text := ""
		if isNamed {
			text = resourceString(data, base, nameValue)
			id = 0
		}
		isDir := target&0x80000000 != 0
		childOffset := base + int(target&0x7fffffff)

		switch depth {
		case 0:
			parseResourceTree(data, base, childOffset, 1, id, text, 0, "", out)
		case 1:
			parseResourceTree(data, base, childOffset, 2, typeID, typeName, id, text, out)
		case 2:
			if isDir || childOffset+16 > len(data) {
				continue
			}
			dataRVA := binary.LittleEndian.Uint32(data[childOffset : childOffset+4])
			dataSize := binary.LittleEndian.Uint32(data[childOffset+4 : childOffset+8])
			codePage := binary.LittleEndian.Uint32(data[childOffset+8 : childOffset+12])
			fileOffset, ok := rvaToOffset(data, dataRVA)
			if !ok || dataSize > 64*1024*1024 || fileOffset+int64(dataSize) > int64(len(data)) {
				continue
			}
			sum := sha256Bytes(data[fileOffset : fileOffset+int64(dataSize)])
			*out = append(*out, ResourceEntry{
				TypeID: id, TypeName: text,
				NameID: typeID, NameString: typeName,
				LangID: id, LangName: text,
				RVA: dataRVA, Size: dataSize,
				FileOffset: fileOffset, CodePage: codePage, SHA256: sum,
			})
			// Re-map the identifiers collected at earlier levels
			last := &(*out)[len(*out)-1]
			last.TypeID = typeID
			last.TypeName = typeName
			last.NameID = nameID
			last.NameString = nameString
			last.LangID = id
			last.LangName = text
		}
	}
}

// ListResources enumerates all resources in a PE file
func (a *App) ListResources(filePath string) *ResourceList {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &ResourceList{Error: "Failed to read file"}
	}
	rva, _, _, _, ok := resourceLocation(data)
	if !ok {
		return &ResourceList{Error: "No resource directory"}
	}
	base, ok := rvaToOffset(data, rva)
	if !ok {
		return &ResourceList{Error: "Resource directory RVA is invalid"}
	}
	entries := make([]ResourceEntry, 0)
	parseResourceTree(data, int(base), int(base), 0, 0, "", 0, "", &entries)
	return &ResourceList{Success: true, Resources: entries}
}

func matchResource(entry ResourceEntry, resourceType, name string, lang uint32) bool {
	typeMatch := resourceType == "" || strings.EqualFold(entry.TypeName, resourceType) ||
		strings.EqualFold(resourceTypeName(entry.TypeID), resourceType) ||
		resourceType == fmt.Sprintf("%d", entry.TypeID)
	nameMatch := name == "" || strings.EqualFold(entry.NameString, name) || name == fmt.Sprintf("%d", entry.NameID)
	return typeMatch && nameMatch && (lang == 0 || entry.LangID == lang)
}

// ReadResource returns the raw bytes of one resource as hex
func (a *App) ReadResource(filePath string, resourceType string, name string, lang uint32) *ResourceData {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &ResourceData{Error: "Failed to read file"}
	}
	list := a.ListResources(filePath)
	if !list.Success {
		return &ResourceData{Error: list.Error}
	}
	for _, entry := range list.Resources {
		if matchResource(entry, resourceType, name, lang) {
			start, end := int(entry.FileOffset), int(entry.FileOffset)+int(entry.Size)
			if end > len(data) {
				return &ResourceData{Error: "Resource data out of bounds"}
			}
			return &ResourceData{
				Success: true,
				Type:    entry.TypeName,
				Name:    entry.NameString,
				Lang:    entry.LangID,
				Size:    int(entry.Size),
				DataHex: hex.EncodeToString(data[start:end]),
			}
		}
	}
	return &ResourceData{Error: "Resource not found"}
}

// resourceBuilder constructs a fresh .rsrc blob
type resourceBuilder struct {
	data     []byte
	baseVA   uint32
	strings  map[string]uint32
	nextBlob int
}

func (b *resourceBuilder) alloc(size int) int {
	offset := len(b.data)
	b.data = append(b.data, make([]byte, size)...)
	return offset
}

func (b *resourceBuilder) put32(offset int, value uint32) {
	binary.LittleEndian.PutUint32(b.data[offset:offset+4], value)
}

func (b *resourceBuilder) put16(offset int, value uint16) {
	binary.LittleEndian.PutUint16(b.data[offset:offset+2], value)
}

func (b *resourceBuilder) addString(value string) uint32 {
	if off, ok := b.strings[value]; ok {
		return off
	}
	units := utf16.Encode([]rune(value))
	off := b.alloc(2 + len(units)*2)
	b.put16(off, uint16(len(units)))
	for i, unit := range units {
		b.put16(off+2+i*2, unit)
	}
	b.strings[value] = uint32(off)
	return uint32(off)
}

type flatResource struct {
	typeID     uint32
	typeName   string
	nameID     uint32
	nameString string
	langID     uint32
	langName   string
	codePage   uint32
	data       []byte
}

func flatResources(filePath string) ([]flatResource, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	list := &ResourceList{}
	rva, _, _, _, ok := resourceLocation(data)
	if !ok {
		return nil, fmt.Errorf("no resource directory")
	}
	base, ok := rvaToOffset(data, rva)
	if !ok {
		return nil, fmt.Errorf("invalid resource directory")
	}
	parseResourceTree(data, int(base), int(base), 0, 0, "", 0, "", &list.Resources)
	out := make([]flatResource, 0, len(list.Resources))
	for _, entry := range list.Resources {
		start, end := int(entry.FileOffset), int(entry.FileOffset)+int(entry.Size)
		if end > len(data) {
			return nil, fmt.Errorf("resource data out of bounds")
		}
		out = append(out, flatResource{
			typeID: entry.TypeID, typeName: entry.TypeName,
			nameID: entry.NameID, nameString: entry.NameString,
			langID: entry.LangID, langName: entry.LangName,
			codePage: entry.CodePage,
			data:     append([]byte(nil), data[start:end]...),
		})
	}
	return out, nil
}

func selectResourceType(value string) (uint32, string) {
	for id, name := range resourceTypeNames {
		if strings.EqualFold(value, name) || value == fmt.Sprintf("%d", id) {
			return id, ""
		}
	}
	if parsed, err := strconv.ParseUint(value, 10, 32); err == nil {
		return uint32(parsed), ""
	}
	return 0, value
}

func buildResourceBlob(entries []flatResource, baseVA uint32) []byte {
	type langNode struct {
		id    uint32
		name  string
		named bool
		entry flatResource
	}
	type nameNode struct {
		id    uint32
		name  string
		named bool
		langs []*langNode
	}
	type typeNode struct {
		id    uint32
		name  string
		named bool
		names []*nameNode
	}

	types := make([]*typeNode, 0)
	for i := range entries {
		entry := entries[i]
		tid, tname := entry.typeID, entry.typeName
		named := tname != ""
		if named {
			tid = 0
		}
		var t *typeNode
		for _, candidate := range types {
			if (named && candidate.named && candidate.name == tname) || (!named && !candidate.named && candidate.id == tid) {
				t = candidate
				break
			}
		}
		if t == nil {
			t = &typeNode{id: tid, name: tname, named: named}
			types = append(types, t)
		}
		nid, nname := entry.nameID, entry.nameString
		nNamed := nname != ""
		if nNamed {
			nid = 0
		}
		var n *nameNode
		for _, candidate := range t.names {
			if (nNamed && candidate.named && candidate.name == nname) || (!nNamed && !candidate.named && candidate.id == nid) {
				n = candidate
				break
			}
		}
		if n == nil {
			n = &nameNode{id: nid, name: nname, named: nNamed}
			t.names = append(t.names, n)
		}
		lid, lname := entry.langID, entry.langName
		lNamed := lname != ""
		if lNamed {
			lid = 0
		}
		n.langs = append(n.langs, &langNode{id: lid, name: lname, named: lNamed, entry: entry})
	}

	sortTypes := func(a, b *typeNode) bool {
		if a.named != b.named {
			return !a.named
		}
		if a.named {
			return a.name < b.name
		}
		return a.id < b.id
	}
	sort.Slice(types, func(i, j int) bool { return sortTypes(types[i], types[j]) })
	for _, t := range types {
		sort.Slice(t.names, func(i, j int) bool {
			a, b := t.names[i], t.names[j]
			if a.named != b.named {
				return !a.named
			}
			if a.named {
				return a.name < b.name
			}
			return a.id < b.id
		})
		for _, n := range t.names {
			sort.Slice(n.langs, func(i, j int) bool {
				a, b := n.langs[i], n.langs[j]
				if a.named != b.named {
					return !a.named
				}
				if a.named {
					return a.name < b.name
				}
				return a.id < b.id
			})
		}
	}

	b := &resourceBuilder{baseVA: baseVA, strings: make(map[string]uint32)}
	rootOff := b.alloc(16 + len(types)*8)
	typeOffs := make([]int, len(types))
	for i, t := range types {
		typeOffs[i] = b.alloc(16 + len(t.names)*8)
	}
	nameOffs := make([][]int, len(types))
	langOffs := make([][][]int, len(types))
	for i, t := range types {
		nameOffs[i] = make([]int, len(t.names))
		langOffs[i] = make([][]int, len(t.names))
		for j, n := range t.names {
			nameOffs[i][j] = b.alloc(16 + len(n.langs)*8)
			langOffs[i][j] = make([]int, len(n.langs))
			for k := range n.langs {
				langOffs[i][j][k] = b.alloc(16)
			}
		}
	}
	// Strings and blobs
	nameStrings := make([][][]uint32, len(types))
	typeStrings := make([]uint32, len(types))
	for i, t := range types {
		if t.named {
			typeStrings[i] = b.addString(t.name) | 0x80000000
		}
		nameStrings[i] = make([][]uint32, len(t.names))
		for j, n := range t.names {
			nameStrings[i][j] = make([]uint32, len(n.langs))
			for k, l := range n.langs {
				if l.named {
					nameStrings[i][j][k] = b.addString(l.name) | 0x80000000
				}
			}
		}
	}
	blobOffsets := make([][][]int, len(types))
	for i, t := range types {
		blobOffsets[i] = make([][]int, len(t.names))
		for j, n := range t.names {
			blobOffsets[i][j] = make([]int, len(n.langs))
			for k, l := range n.langs {
				off := b.alloc(len(l.entry.data))
				copy(b.data[off:], l.entry.data)
				blobOffsets[i][j][k] = off
			}
		}
	}

	fillDir := func(offset int, entries []uint32, targets []uint32) {
		ids, named := 0, 0
		for _, value := range entries {
			if value&0x80000000 != 0 {
				named++
			} else {
				ids++
			}
		}
		b.put16(offset+12, uint16(named))
		b.put16(offset+14, uint16(ids))
		for i := range entries {
			b.put32(offset+16+i*8, entries[i])
			b.put32(offset+20+i*8, targets[i])
		}
	}

	rootEntries, rootTargets := make([]uint32, len(types)), make([]uint32, len(types))
	for i, t := range types {
		rootEntries[i] = t.id
		if t.named {
			rootEntries[i] = typeStrings[i]
		}
		rootTargets[i] = 0x80000000 | uint32(typeOffs[i])
	}
	fillDir(rootOff, rootEntries, rootTargets)

	for i, t := range types {
		entries, targets := make([]uint32, len(t.names)), make([]uint32, len(t.names))
		for j, n := range t.names {
			entries[j] = n.id
			if n.named {
				entries[j] = b.addString(n.name) | 0x80000000
			}
			targets[j] = 0x80000000 | uint32(nameOffs[i][j])
		}
		fillDir(typeOffs[i], entries, targets)

		for j, n := range t.names {
			langEntries, langTargets := make([]uint32, len(n.langs)), make([]uint32, len(n.langs))
			for k, l := range n.langs {
				langEntries[k] = l.id
				if l.named {
					langEntries[k] = nameStrings[i][j][k]
				}
				langTargets[k] = uint32(langOffs[i][j][k])
				entryOff := langOffs[i][j][k]
				blobOff := blobOffsets[i][j][k]
				b.put32(entryOff, baseVA+uint32(blobOff))
				b.put32(entryOff+4, uint32(len(l.entry.data)))
				b.put32(entryOff+8, l.entry.codePage)
				b.put32(entryOff+12, 0)
			}
			fillDir(nameOffs[i][j], langEntries, langTargets)
		}
	}
	return b.data
}

func decodeResourceData(value string) ([]byte, error) {
	text := strings.TrimSpace(strings.ReplaceAll(value, " ", ""))
	if text == "" {
		return nil, fmt.Errorf("empty resource data")
	}
	return hex.DecodeString(text)
}

// ReplaceResource replaces the bytes of an existing resource
func (a *App) ReplaceResource(filePath string, resourceType string, name string, lang uint32, dataHex string) *ResourceChangeResult {
	newData, err := decodeResourceData(dataHex)
	if err != nil {
		return &ResourceChangeResult{Error: "Invalid resource hex"}
	}
	entries, err := flatResources(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: err.Error()}
	}
	found := false
	for i := range entries {
		entry := entries[i]
		matchesType := resourceType == "" || strings.EqualFold(entry.typeName, resourceType) ||
			strings.EqualFold(resourceTypeName(entry.typeID), resourceType) || resourceType == fmt.Sprintf("%d", entry.typeID)
		matchesName := name == "" || strings.EqualFold(entry.nameString, name) || name == fmt.Sprintf("%d", entry.nameID)
		if matchesType && matchesName && (lang == 0 || entry.langID == lang) {
			entries[i].data = newData
			found = true
			break
		}
	}
	if !found {
		return &ResourceChangeResult{Error: "Resource not found"}
	}
	_, _, sec, _, ok := resourceLocation(mustReadFile(filePath))
	if !ok {
		return &ResourceChangeResult{Error: "No resource section"}
	}
	return a.commitResources(filePath, buildResourceBlob(entries, sec.VirtualAddress), "resource replaced")
}

// AddResource adds a new resource (or replaces it if it already exists)
func (a *App) AddResource(filePath string, resourceType string, name string, lang uint32, dataHex string) *ResourceChangeResult {
	newData, err := decodeResourceData(dataHex)
	if err != nil {
		return &ResourceChangeResult{Error: "Invalid resource hex"}
	}
	entries, err := flatResources(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: err.Error()}
	}
	typeID, typeName := selectResourceType(resourceType)
	if typeName != "" {
		typeID = 0
	}
	nameID, nameString := uint32(0), name
	if parsed, err := strconv.ParseUint(name, 10, 32); err == nil {
		nameID, nameString = uint32(parsed), ""
	}
	if lang == 0 {
		lang = 1033
	}
	for i := range entries {
		entry := entries[i]
		if entry.typeID == typeID && strings.EqualFold(entry.typeName, typeName) &&
			entry.nameID == nameID && strings.EqualFold(entry.nameString, nameString) && entry.langID == lang {
			entries[i].data = newData
			_, _, sec, _, ok := resourceLocation(mustReadFile(filePath))
			if !ok {
				return &ResourceChangeResult{Error: "No resource section"}
			}
			return a.commitResources(filePath, buildResourceBlob(entries, sec.VirtualAddress), "resource updated")
		}
	}
	entries = append(entries, flatResource{
		typeID: typeID, typeName: typeName,
		nameID: nameID, nameString: nameString,
		langID: lang, data: newData, codePage: 1252,
	})
	_, _, sec, _, ok := resourceLocation(mustReadFile(filePath))
	if !ok {
		return &ResourceChangeResult{Error: "No resource section"}
	}
	return a.commitResources(filePath, buildResourceBlob(entries, sec.VirtualAddress), "resource added")
}

// DeleteResource removes a resource from the tree
func (a *App) DeleteResource(filePath string, resourceType string, name string, lang uint32) *ResourceChangeResult {
	entries, err := flatResources(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: err.Error()}
	}
	kept := make([]flatResource, 0, len(entries))
	removed := false
	for _, entry := range entries {
		matchesType := resourceType == "" || strings.EqualFold(entry.typeName, resourceType) ||
			strings.EqualFold(resourceTypeName(entry.typeID), resourceType) || resourceType == fmt.Sprintf("%d", entry.typeID)
		matchesName := name == "" || strings.EqualFold(entry.nameString, name) || name == fmt.Sprintf("%d", entry.nameID)
		if matchesType && matchesName && (lang == 0 || entry.langID == lang) {
			removed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !removed {
		return &ResourceChangeResult{Error: "Resource not found"}
	}
	_, _, sec, _, ok := resourceLocation(mustReadFile(filePath))
	if !ok {
		return &ResourceChangeResult{Error: "No resource section"}
	}
	return a.commitResources(filePath, buildResourceBlob(kept, sec.VirtualAddress), "resource deleted")
}

// ExportResource writes one resource to a file on disk
func (a *App) ExportResource(filePath string, resourceType string, name string, lang uint32, outputPath string) *ResourceChangeResult {
	result := a.ReadResource(filePath, resourceType, name, lang)
	if !result.Success {
		return &ResourceChangeResult{Error: result.Error}
	}
	data, err := hex.DecodeString(result.DataHex)
	if err != nil {
		return &ResourceChangeResult{Error: "Invalid resource data"}
	}
	if err := os.WriteFile(outputPath, data, 0o600); err != nil {
		return &ResourceChangeResult{Error: "Failed to write resource: " + err.Error()}
	}
	return &ResourceChangeResult{Success: true, Message: "Resource exported", Resource: outputPath}
}

// ImportResource reads a file from disk and replaces or adds a resource
func (a *App) ImportResource(filePath string, resourceType string, name string, lang uint32, inputPath string) *ResourceChangeResult {
	data, err := os.ReadFile(inputPath)
	if err != nil {
		return &ResourceChangeResult{Error: "Failed to read resource file"}
	}
	return a.AddResource(filePath, resourceType, name, lang, hex.EncodeToString(data))
}

func mustReadFile(path string) []byte {
	data, _ := os.ReadFile(path)
	return data
}

// VersionResult holds parsed version resource information
type VersionResult struct {
	Success        bool              `json:"success"`
	FileVersion    string            `json:"file_version"`
	ProductVersion string            `json:"product_version"`
	Strings        map[string]string `json:"strings"`
	Error          string            `json:"error"`
}

// VersionInfo parses the RT_VERSION resource (VS_VERSIONINFO)
func (a *App) VersionInfo(filePath string) *VersionResult {
	data := a.ReadResource(filePath, "VERSION", "", 0)
	if !data.Success {
		return &VersionResult{Error: data.Error}
	}
	raw, err := hex.DecodeString(data.DataHex)
	if err != nil {
		return &VersionResult{Error: "Invalid version resource"}
	}
	result := &VersionResult{Strings: make(map[string]string)}
	for offset := 0; offset+56 <= len(raw); offset += 4 {
		if binary.LittleEndian.Uint32(raw[offset:offset+4]) != 0xFEEF04BD {
			continue
		}
		fms := binary.LittleEndian.Uint32(raw[offset+8 : offset+12])
		fls := binary.LittleEndian.Uint32(raw[offset+12 : offset+16])
		pms := binary.LittleEndian.Uint32(raw[offset+16 : offset+20])
		pls := binary.LittleEndian.Uint32(raw[offset+20 : offset+24])
		result.FileVersion = fmt.Sprintf("%d.%d.%d.%d", fms>>16, fms&0xffff, fls>>16, fls&0xffff)
		result.ProductVersion = fmt.Sprintf("%d.%d.%d.%d", pms>>16, pms&0xffff, pls>>16, pls&0xffff)
		result.Success = true
		break
	}
	if !result.Success {
		return &VersionResult{Error: "VS_FIXEDFILEINFO not found"}
	}

	// Walk UTF-16 strings; known keys are followed by their values
	known := map[string]bool{
		"CompanyName": true, "FileDescription": true, "FileVersion": true,
		"InternalName": true, "LegalCopyright": true, "OriginalFilename": true,
		"ProductName": true, "ProductVersion": true, "LegalTrademarks": true,
		"Comments": true, "PrivateBuild": true, "SpecialBuild": true,
	}
	i := 0
	for i+2 <= len(raw) {
		length := int(binary.LittleEndian.Uint16(raw[i : i+2]))
		if length < 1 || length > 128 || i+2+length*2 > len(raw) {
			i++
			continue
		}
		units := make([]uint16, length)
		for j := 0; j < length; j++ {
			units[j] = binary.LittleEndian.Uint16(raw[i+2+j*2 : i+4+j*2])
		}
		text := string(utf16.Decode(units))
		end := i + 2 + length*2
		if end+2 <= len(raw) {
			valueLen := int(binary.LittleEndian.Uint16(raw[end : end+2]))
			valueStart := end + 2
			if valueLen <= 512 && valueStart+valueLen*2 <= len(raw) {
				valueUnits := make([]uint16, valueLen)
				for j := 0; j < valueLen; j++ {
					valueUnits[j] = binary.LittleEndian.Uint16(raw[valueStart+j*2 : valueStart+2+j*2])
				}
				if known[text] {
					result.Strings[text] = string(utf16.Decode(valueUnits))
				}
			}
		}
		i = end
	}
	return result
}

// commitResources writes a new .rsrc blob, growing the file if needed
func (a *App) commitResources(filePath string, blob []byte, description string) *ResourceChangeResult {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: "Failed to read file"}
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: "Failed to stat file"}
	}
	_, _, sec, sectionOffset, ok := resourceLocation(data)
	if !ok {
		return &ResourceChangeResult{Error: "No resource section"}
	}

	var newData []byte
	baseVA := sec.VirtualAddress
	if len(blob) <= int(sec.RawSize) {
		newData = append([]byte(nil), data...)
		copy(newData[int(sec.RawOffset):int(sec.RawOffset)+len(blob)], blob)
		for i := int(sec.RawOffset) + len(blob); i < int(sec.RawOffset)+int(sec.RawSize); i++ {
			newData[i] = 0
		}
	} else {
		aligned := (len(blob) + 511) & ^511
		newData = append([]byte(nil), data...)
		newRaw := uint32(len(newData))
		newData = append(newData, make([]byte, aligned)...)
		copy(newData[int(newRaw):], blob)
		binary.LittleEndian.PutUint32(newData[sectionOffset+16:sectionOffset+20], uint32(aligned))
		binary.LittleEndian.PutUint32(newData[sectionOffset+20:sectionOffset+24], newRaw)
		vs := binary.LittleEndian.Uint32(newData[sectionOffset+8 : sectionOffset+12])
		if uint32(aligned) > vs {
			binary.LittleEndian.PutUint32(newData[sectionOffset+8:sectionOffset+12], uint32(aligned))
		}
	}

	// Update the resource data directory RVA and size
	pe := int64(binary.LittleEndian.Uint32(newData[60:64]))
	opt := pe + 24
	if binary.LittleEndian.Uint16(newData[opt:opt+2]) == 0x20b {
		opt += 16
	}
	dirOff := opt + 96
	binary.LittleEndian.PutUint32(newData[dirOff+16:dirOff+20], baseVA)
	binary.LittleEndian.PutUint32(newData[dirOff+20:dirOff+24], uint32(len(blob)))

	if err := snapshotHistory(filePath, data); err != nil {
		return &ResourceChangeResult{Error: "Failed to save restore point"}
	}
	backup, err := backupPath(filePath)
	if err != nil {
		return &ResourceChangeResult{Error: "Failed to resolve backup"}
	}
	a.mu.Lock()
	if !a.patched[filePath] {
		if _, statErr := os.Stat(backup); statErr != nil {
			if err := atomicWrite(backup, data, 0o600); err != nil {
				a.mu.Unlock()
				return &ResourceChangeResult{Error: "Failed to create backup"}
			}
		}
		a.backup[filePath] = append([]byte(nil), data...)
	}
	a.patched[filePath] = true
	a.mu.Unlock()

	if err := atomicWrite(filePath, newData, info.Mode().Perm()); err != nil {
		return &ResourceChangeResult{Error: "Failed to write file: " + err.Error()}
	}
	sum := sha256Bytes(newData)
	a.mcp.Log("ui", "resource_commit", fmt.Sprintf("%s: %s", description, filePath), true)
	return &ResourceChangeResult{Success: true, Message: description, NewHash: sum, Resource: description}
}
