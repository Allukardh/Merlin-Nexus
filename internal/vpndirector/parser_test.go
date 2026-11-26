package vpndirector

import "testing"

func TestParseAndFilterRuleList(t *testing.T) {
	raw := "<1>PS5>192.0.2.44>>WGC1<0>TV>192.0.2.45>>WGC1<1>Laptop>192.0.2.46>><1>BadIP>999.1.1.1>>wgc1"

	rules, err := ParseRuleList(raw)
	if err != nil {
		t.Fatalf("ParseRuleList() error = %v", err)
	}
	if len(rules) != 3 {
		t.Fatalf("len(rules) = %d, want 3", len(rules))
	}
	if rules[0].Interface != "wgc1" || rules[2].Interface != "wan" {
		t.Fatalf("unexpected normalized interfaces: %+v", rules)
	}

	managed := ManagedRules(rules)
	if len(managed) != 1 || managed[0].Label != "PS5" {
		t.Fatalf("ManagedRules() = %+v, want only PS5", managed)
	}
}

func TestParseRuleListRequiresValidRecord(t *testing.T) {
	if _, err := ParseRuleList("<garbage"); err == nil {
		t.Fatal("ParseRuleList() error = nil, want error")
	}
}
