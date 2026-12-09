package main

import "testing"

func TestParseInterfaceArgs(t *testing.T) {
	if got, err := parseInterfaceArgs([]string{"en0", "vlan0"}); err != nil || got != [2]string{"en0", "vlan0"} {
		t.Fatalf("parseInterfaceArgs valid = %v, %v", got, err)
	}
	if got, err := parseInterfaceArgs([]string{" en0 ", " vlan0 "}); err != nil || got != [2]string{"en0", "vlan0"} {
		t.Fatalf("parseInterfaceArgs trimmed = %v, %v", got, err)
	}
	for _, bad := range [][]string{
		nil,
		{"en0"},
		{"en0", "vlan0", "en6"},
		{"en0", "en0"},
		{"en0", " en0 "},
		{"en0", "   "},
		{"", "vlan0"},
	} {
		if got, err := parseInterfaceArgs(bad); err == nil {
			t.Fatalf("parseInterfaceArgs(%v) = %v, want error", bad, got)
		}
	}
}
