package measureproof

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestContainmentScopeAndRows(t *testing.T) {
	pilot := containmentCells(containmentPilot)
	cells := containmentCells(containmentMatrix)
	if len(pilot) != 1 || len(cells) != 10 || pilot[0] != cells[0] || len(containmentCells(0)) != 0 {
		t.Fatal("scope")
	}
	for _, scope := range []containmentScope{containmentPilot, containmentMatrix} {
		cs := containmentCells(scope)
		for _, active := range append([]*containmentCell{nil}, ptrCells(cs)...) {
			rows, ok := containmentRows(scope, active)
			n := 2 + 2*len(cs)
			if active != nil {
				n++
			}
			if !ok || len(rows) != n || !containmentPolicy(strings.Join(rows, "\n"), scope, active) {
				t.Fatal(scope, active, rows)
			}
			for i := 1; i < len(rows)-1; i++ {
				bad := append([]string(nil), rows...)
				bad = append(bad[:i], bad[i+1:]...)
				if containmentPolicy(strings.Join(bad, "\n"), scope, active) {
					t.Fatal("missing row admitted")
				}
			}
			for _, bad := range []string{strings.Join(rows, "\n") + "\n99: from all lookup foreign", strings.Replace(strings.Join(rows, "\n"), "iif lo", "iif br0", 1), strings.Replace(strings.Join(rows, "\n"), "prohibit", "lookup main", 1), strings.Replace(strings.Join(rows, "\n"), "fwmark 0x40000000", "fwmark 0x40000000/0xff000000", 1)} {
				if containmentPolicy(bad, scope, active) {
					t.Fatal("foreign shape admitted")
				}
			}
		}
	}
	if _, ok := containmentRows(containmentPilot, &cells[1]); ok {
		t.Fatal("pilot expansion")
	}
	bad := cells[0]
	bad.mark |= 1
	if _, ok := containmentRows(containmentMatrix, &bad); ok {
		t.Fatal("variant lookup admitted")
	}
}

func ptrCells(cells []containmentCell) []*containmentCell {
	out := make([]*containmentCell, len(cells))
	for i := range cells {
		out[i] = &cells[i]
	}
	return out
}

func TestContainmentIsolationMatrix(t *testing.T) {
	cells := containmentCells(containmentMatrix)
	for _, active := range append([]*containmentCell{nil}, ptrCells(cells)...) {
		for _, c := range cells {
			for _, mark := range []uint32{c.mark, c.mark | 1} {
				got, iface := containmentSelect(containmentMatrix, active, true, c.target.Addr(), mark)
				want, path := containmentProhibit, ""
				if active != nil && *active == c && mark == c.mark {
					want, path = containmentLookup, c.iface
				}
				if got != want || iface != path {
					t.Fatal(active, c, mark, got, iface)
				}
			}
			for _, local := range []bool{true, false} {
				if got, _ := containmentSelect(containmentMatrix, active, local, c.target.Addr(), 0); got != containmentOutside {
					t.Fatal("unmarked intercepted")
				}
			}
			if got, _ := containmentSelect(containmentMatrix, active, false, c.target.Addr(), c.mark); got != containmentOutside {
				t.Fatal("forwarded traffic intercepted")
			}
			if got, _ := containmentSelect(containmentMatrix, active, true, netip.MustParseAddr("2001:db8::55"), c.mark); got != containmentOutside {
				t.Fatal("foreign target intercepted")
			}
		}
	}
	for i, c := range cells {
		for j, d := range cells {
			if i != j && (c.guard == d.guard || c.iface != d.iface && (c.mark == d.mark || c.mark|1 == d.mark|1)) {
				t.Fatal(fmt.Sprintf("collision %v %v", c, d))
			}
		}
	}
}
