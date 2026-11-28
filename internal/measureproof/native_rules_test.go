package measureproof

import (
	"slices"
	"testing"
)

func TestNativeRuleGrammar(t *testing.T) {
	for _, iface := range []string{"wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for _, endpoint := range []string{"cloudflare", "google"} {
			c, _ := makeCycleCell(iface, endpoint)
			for _, op := range []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard} {
				a, ok := nativeRuleArgs(c, op)
				if !ok {
					t.Fatal(c, op)
				}
				verb, pref := "add", "10001"
				if op == deleteGuard || op == deleteLookup {
					verb = "del"
				}
				if op == addLookup || op == deleteLookup {
					pref = "10000"
				}
				want := []string{"-6", "rule", verb, "pref", pref, "iif", "lo", "to", c.target.Addr().String() + "/128", "fwmark", "0x40000000/0xffffffff"}
				if pref == "10000" {
					want = append(want, "lookup", iface)
				} else {
					want = append(want, "prohibit")
				}
				if !slices.Equal(a, want) {
					t.Fatal(a, want)
				}
			}
			if _, ok := nativeRuleArgs(c, 0); ok {
				t.Fatal("unknown operation")
			}
			c.mark = 0
			if _, ok := nativeRuleArgs(c, addGuard); ok {
				t.Fatal("wrong mark")
			}
		}
	}
	c, _ := makeCycleCell("ppp0", "google")
	if _, ok := nativeRuleArgs(c, addGuard); ok {
		t.Fatal("WAN mutation")
	}
}
func TestNativeProhibit(t *testing.T) {
	for _, v := range []struct {
		code int
		raw  string
		ok   bool
	}{{2, "RTNETLINK answers: Permission denied\n", true}, {1, "RTNETLINK answers: Permission denied", false}, {0, "RTNETLINK answers: Permission denied", false}, {2, "RTNETLINK answers: Network is unreachable", false}, {2, "Permission denied", false}, {2, "RTNETLINK answers: Permission denied\nextra", false}, {-1, "RTNETLINK answers: Permission denied", false}} {
		if nativeProhibit(v.code, v.raw) != v.ok {
			t.Fatal(v)
		}
	}
}
