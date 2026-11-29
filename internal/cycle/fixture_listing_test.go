package cycle

import (
	"sort"
	"strings"
	"testing"
)

// Reference the previous formatter independently. It intentionally keeps the
// old concatenation, including empty tokens and rows, in this small test only.
func oldFixtureListing(f *fixtureTable) string {
	out := "-P " + f.parent + " ACCEPT\n"
	var keys []string
	for key := range f.chains {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if key != f.parent {
			out += "-N " + key + "\n"
		}
	}
	for _, key := range keys {
		for _, row := range f.chains[key] {
			out += "-A " + key + " " + strings.Join(row, " ") + "\n"
		}
	}
	return out
}

func TestFullKernelFirewallListingEquivalence(t *testing.T) {
	k := newFull(t)
	for _, table := range []struct{ bin, name string }{
		{"iptables", "filter"}, {"ip6tables", "filter"}, {"ip6tables", "mangle"},
	} {
		t.Run(table.bin+"/"+table.name, func(t *testing.T) {
			f := k.tables[table.bin+"/"+table.name]
			check := func() string {
				t.Helper()
				writes := k.writes
				got, err := k.firewall(table.bin, []string{"-t", table.name, "-S"})
				if err != nil || got != oldFixtureListing(f) || k.writes != writes {
					t.Fatalf("listing changed: %q, err=%v, writes=%d/%d", got, err, k.writes, writes)
				}
				return got
			}
			initial := check()
			for _, args := range [][]string{
				{"-N", "ZZ"},
				{"-N", "AA"},
				{"-A", "ZZ", "-j", "ACCEPT"},
				{"-A", "AA", "-m", "comment", "--comment", "two words", "", "-j", "DROP"},
				{"-I", f.parent, "1", "-j", "AA"},
				{"-A", "ZZ"},
				{"-D", f.parent, "-j", "AA"},
				{"-D", "ZZ", "-j", "ACCEPT"},
				{"-D", "ZZ"},
				{"-X", "ZZ"},
				{"-D", "AA", "-m", "comment", "--comment", "two words", "", "-j", "DROP"},
				{"-X", "AA"},
			} {
				if _, err := k.firewall(table.bin, append([]string{"-t", table.name}, args...)); err != nil {
					t.Fatal(args, err)
				}
				check()
			}
			if got := check(); got != initial {
				t.Fatal("fixture did not return to original listing")
			}
		})
	}
}
