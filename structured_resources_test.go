package main

import "testing"

func TestStringTableRoundTrip(t *testing.T) {
	table := map[string]string{
		"0": "hello", "3": "world", "15": "sixteenth",
	}
	raw := encodeStringTable(table)
	parsed := parseStringTable(raw)
	if parsed["0"] != "hello" || parsed["3"] != "world" || parsed["15"] != "sixteenth" {
		t.Fatalf("round trip = %+v", parsed)
	}
	if len(parsed) != 16 {
		t.Fatalf("expected 16 slots, got %d", len(parsed))
	}
}

func TestStringBlockMapping(t *testing.T) {
	if stringBlockName(0) != 1 || stringBlockName(15) != 1 || stringBlockName(16) != 2 {
		t.Fatal("wrong block mapping")
	}
	if stringBlockIndex(0) != "0" || stringBlockIndex(17) != "1" {
		t.Fatal("wrong index mapping")
	}
}
