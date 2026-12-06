package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
)

// AssembleResult is the encoded bytes for an assembly instruction
type AssembleResult struct {
	Success bool   `json:"success"`
	Bytes   string `json:"bytes"`
	Length  int    `json:"length"`
	Error   string `json:"error"`
}

// Assemble encodes a small, high-value x86/x64 instruction set.
// Branch targets may be absolute ("0x1000", resolved against currentOffset)
// or relative ("+16", "-8"). currentOffset is a file offset or any numeric base.
func (a *App) Assemble(text string, currentOffset string) *AssembleResult {
	fail := func(message string) *AssembleResult {
		return &AssembleResult{Error: message}
	}
	line := strings.ToLower(strings.TrimSpace(text))
	if line == "" {
		return fail("Empty instruction")
	}
	current, err := parseNumber(currentOffset)
	if currentOffset == "" {
		current = 0
	}
	if currentOffset != "" && err != nil {
		return fail("Invalid current offset")
	}

	fields := strings.Fields(strings.ReplaceAll(line, ",", " "))
	mnemonic := fields[0]

	// Direct hex bytes pass through
	if strings.HasPrefix(line, "0x") || strings.Contains(line, " ") {
		if allHex := everyHexToken(fields); allHex {
			bytes, err := parseHexBytes(line)
			if err == nil && len(bytes) > 0 {
				return &AssembleResult{Success: true, Bytes: fmt.Sprintf("%x", bytes), Length: len(bytes)}
			}
		}
	}

	encodeBranch := func(opcode byte, prefix []byte, operand string) *AssembleResult {
		if len(fields) < 2 {
			return fail("Missing branch target")
		}
		target, err := parseTarget(operand)
		if err != nil {
			return fail("Invalid branch target")
		}
		distance := target
		if !strings.HasPrefix(strings.TrimSpace(operand), "+") && !strings.HasPrefix(strings.TrimSpace(operand), "-") {
			distance = target - current
		}
		length := len(prefix) + 5
		rel := int32(distance - int64(length))
		out := append([]byte(nil), prefix...)
		out = append(out, opcode)
		imm := make([]byte, 4)
		binary.LittleEndian.PutUint32(imm, uint32(rel))
		out = append(out, imm...)
		return &AssembleResult{Success: true, Bytes: fmt.Sprintf("%x", out), Length: len(out)}
	}

	switch mnemonic {
	case "nop":
		count := 1
		if len(fields) > 1 {
			count, err = strconv.Atoi(fields[1])
			if err != nil || count < 1 || count > 4096 {
				return fail("Invalid NOP count")
			}
		}
		out := make([]byte, count)
		for i := range out {
			out[i] = 0x90
		}
		return &AssembleResult{Success: true, Bytes: fmt.Sprintf("%x", out), Length: count}
	case "int3":
		return &AssembleResult{Success: true, Bytes: "cc", Length: 1}
	case "ret":
		return &AssembleResult{Success: true, Bytes: "c3", Length: 1}
	case "leave":
		return &AssembleResult{Success: true, Bytes: "c9", Length: 1}
	case "jmp":
		return encodeBranch(0xE9, nil, fields[1])
	case "call":
		return encodeBranch(0xE8, nil, fields[1])
	case "je", "jz":
		return encodeBranch(0x84, []byte{0x0F}, fields[1])
	case "jne", "jnz":
		return encodeBranch(0x85, []byte{0x0F}, fields[1])
	case "jg":
		return encodeBranch(0x8F, []byte{0x0F}, fields[1])
	case "xor":
		if len(fields) >= 3 {
			left, right := fields[1], fields[2]
			if (left == "eax" && right == "eax") || (left == "ecx" && right == "ecx") ||
				(left == "edx" && right == "edx") {
				reg := map[string]byte{"eax": 0xC0, "ecx": 0xC9, "edx": 0xD2}[left]
				return &AssembleResult{Success: true, Bytes: fmt.Sprintf("31%02x", reg), Length: 2}
			}
			if left == "rax" && right == "rax" {
				return &AssembleResult{Success: true, Bytes: "4831c0", Length: 3}
			}
		}
	case "mov":
		if len(fields) >= 3 {
			value, err := parseTarget(fields[2])
			if err != nil {
				return fail("Invalid immediate")
			}
			switch fields[1] {
			case "eax", "ecx", "edx", "ebx", "esi", "edi":
				regs := map[string]byte{"eax": 0xB8, "ecx": 0xB9, "edx": 0xBA, "ebx": 0xBB, "esi": 0xBE, "edi": 0xBF}
				out := []byte{regs[fields[1]]}
				imm := make([]byte, 4)
				binary.LittleEndian.PutUint32(imm, uint32(value))
				out = append(out, imm...)
				return &AssembleResult{Success: true, Bytes: fmt.Sprintf("%x", out), Length: 5}
			case "rax":
				out := []byte{0x48, 0xB8}
				imm := make([]byte, 8)
				binary.LittleEndian.PutUint64(imm, uint64(value))
				out = append(out, imm...)
				return &AssembleResult{Success: true, Bytes: fmt.Sprintf("%x", out), Length: 10}
			}
		}
	}
	return fail("Unsupported instruction: " + text)
}

func everyHexToken(tokens []string) bool {
	if len(tokens) == 0 {
		return false
	}
	for _, token := range tokens {
		text := strings.TrimPrefix(token, "0x")
		text = strings.TrimPrefix(text, "0X")
		if text == "" {
			return false
		}
		for _, ch := range text {
			if !strings.ContainsRune("0123456789abcdef", ch) {
				return false
			}
		}
	}
	return true
}

func parseTarget(value string) (int64, error) {
	text := strings.TrimSpace(value)
	if strings.HasPrefix(text, "+") || strings.HasPrefix(text, "-") {
		return strconv.ParseInt(text, 0, 64)
	}
	return parseNumber(text)
}

// AssemblePatch encodes an instruction and applies it at a file offset.
// Optional expect gates the patch on the original bytes.
func (a *App) AssemblePatch(filePath string, offsetValue string, instruction string, expect string) *PatchResult {
	encoded := a.Assemble(instruction, offsetValue)
	if !encoded.Success {
		return &PatchResult{Success: false, Message: encoded.Error}
	}
	if strings.TrimSpace(expect) != "" {
		preview := a.PreviewPatch(filePath, offsetValue, encoded.Bytes)
		if !preview.Success {
			return &PatchResult{Success: false, Message: preview.Error}
		}
		expected, err := parseHexBytes(expect)
		if err != nil || fmt.Sprintf("%x", expected) != preview.Original {
			return &PatchResult{Success: false, Message: "Expected bytes mismatch"}
		}
	}
	result := a.ApplyPatch(filePath, offsetValue, encoded.Bytes)
	if result.Success {
		result.Message = "Instruction applied: " + instruction
	}
	return result
}
