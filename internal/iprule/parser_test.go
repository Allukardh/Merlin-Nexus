package iprule

import (
	"strings"
	"testing"
)

func TestParseForensicShape(t *testing.T) {
	input := `0: from all lookup local
20: from all lookup 8437
11210: from 192.0.2.44 lookup wgc2
32766: from all lookup main
32767: from all lookup default
`
	rules, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	got := TablesForIP(rules, "192.0.2.44")
	if len(got) != 1 || got[0].Priority != 11210 || got[0].Table != "wgc2" {
		t.Fatalf("TablesForIP() = %+v", got)
	}
}

func TestTablesForIPAcceptsHostPrefix(t *testing.T) {
	rules := []Rule{{Priority: 11210, From: "192.0.2.44/32", Table: "wgc2"}}
	got := TablesForIP(rules, "192.0.2.44")
	if len(got) != 1 || got[0].Table != "wgc2" {
		t.Fatalf("TablesForIP() = %+v", got)
	}
}
