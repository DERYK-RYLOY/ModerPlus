package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

// TableInfo is one CLI metadata table
type TableInfo struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	Rows uint32 `json:"rows"`
}

// TableList is the result of a table inventory
type TableList struct {
	Success bool        `json:"success"`
	Tables  []TableInfo `json:"tables"`
	Error   string      `json:"error"`
}

var tableNames = []string{
	"Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr", "Param",
	"InterfaceImpl", "MemberRef", "Constant", "CustomAttribute", "FieldMarshal", "DeclSecurity", "ClassLayout",
	"FieldLayout", "StandAloneSig", "EventMap", "EventPtr", "Event", "PropertyMap", "PropertyPtr", "Property",
	"MethodSemantics", "MethodImpl", "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA", "ENCLog", "ENCMap",
	"Assembly", "AssemblyProcessor", "AssemblyOS", "AssemblyRef", "AssemblyRefProcessor", "AssemblyRefOS",
	"File", "ExportedType", "ManifestResource", "NestedClass", "GenericParam", "MethodSpec", "GenericParamConstraint",
}

// ListDotNetTables lists all populated CLI metadata tables with row counts
func (a *App) ListDotNetTables(filePath string) *TableList {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return &TableList{Error: "Failed to read file"}
	}
	rows, err := metadataRowCounts(data)
	if err != nil {
		return &TableList{Error: err.Error()}
	}
	tables := make([]TableInfo, 0)
	for i, count := range rows {
		if count > 0 {
			name := fmt.Sprintf("Table_0x%02x", i)
			if i < len(tableNames) {
				name = tableNames[i]
			}
			tables = append(tables, TableInfo{ID: i, Name: name, Rows: count})
		}
	}
	return &TableList{Success: true, Tables: tables}
}

func metadataRowCounts(data []byte) ([]uint32, error) {
	clrRVA, _, ok := dataDirectoryRVA(data, 14)
	if !ok || clrRVA == 0 {
		return nil, fmt.Errorf("no CLR header")
	}
	clrOff, ok := rvaToOffset(data, clrRVA)
	if !ok || clrOff+24 > int64(len(data)) {
		return nil, fmt.Errorf("invalid CLR header")
	}
	metaRVA := binary.LittleEndian.Uint32(data[clrOff+8 : clrOff+12])
	base, ok := rvaToOffset(data, metaRVA)
	if !ok || base+16 > int64(len(data)) {
		return nil, fmt.Errorf("invalid metadata RVA")
	}
	m := data[base:]
	if len(m) < 4 || binary.LittleEndian.Uint32(m[0:4]) != 0x424A5342 {
		return nil, fmt.Errorf("bad metadata signature")
	}
	versionLen := int(binary.LittleEndian.Uint32(m[12:16]))
	pos := 16 + versionLen
	if pos%4 != 0 {
		pos += 4 - pos%4
	}
	if pos+4 > len(m) {
		return nil, fmt.Errorf("truncated metadata")
	}
	numStreams := int(binary.LittleEndian.Uint16(m[pos+2 : pos+4]))
	pos += 4

	tablesStream := -1
	for i := 0; i < numStreams; i++ {
		if pos+8 > len(m) {
			return nil, fmt.Errorf("truncated stream header")
		}
		offset := int(binary.LittleEndian.Uint32(m[pos : pos+4]))
		nameStart := pos + 8
		nameEnd := nameStart
		for nameEnd < len(m) && m[nameEnd] != 0 {
			nameEnd++
		}
		name := string(m[nameStart:nameEnd])
		if name == "#~" || name == "#-" {
			tablesStream = offset
		}
		nameLen := (nameEnd - nameStart) + 1
		if nameLen%4 != 0 {
			nameLen += 4 - nameLen%4
		}
		pos = nameStart + nameLen
	}
	if tablesStream < 0 {
		return nil, fmt.Errorf("no #~ tables stream")
	}
	t := m[tablesStream:]
	if len(t) < 24 {
		return nil, fmt.Errorf("truncated tables stream")
	}
	valid := binary.LittleEndian.Uint64(t[8:16])
	rowPos := 24
	rows := make([]uint32, 64)
	for i := 0; i < 64; i++ {
		if valid&(1<<uint(i)) != 0 {
			if rowPos+4 > len(t) {
				return nil, fmt.Errorf("truncated row counts")
			}
			rows[i] = binary.LittleEndian.Uint32(t[rowPos : rowPos+4])
			rowPos += 4
		}
	}
	return rows, nil
}
