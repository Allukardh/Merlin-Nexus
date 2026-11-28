package measureproof

import (
	"fmt"
	"net/netip"
	"slices"
)

// G5 is an offline policy contract, NOT an approved native allocation.
// Keep it separate from the original R3/R4 mark, environment and cycle types.
// One exact pilot cell is the first possible physical scope; the full matrix
// is only a model for checking inter-path isolation before expanding scope.
type containmentCell struct {
	iface  string
	target netip.AddrPort
	mark   uint32
	guard  int
}

type containmentScope uint8

const (
	containmentPilot containmentScope = iota + 1
	containmentMatrix
)

func containmentCells(scope containmentScope) []containmentCell {
	if scope != containmentPilot && scope != containmentMatrix {
		return nil
	}
	var cells []containmentCell
	for i, iface := range []string{"wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for j, endpoint := range []string{"cloudflare", "google"} {
			c, _ := makeCycleCell(iface, endpoint)
			// Proposed full-mask marks; native collision audit is still required.
			// Reserve the low bit for Merlin's observed set-xmark 0x1/0x1.
			cells = append(cells, containmentCell{iface, c.target, 0x40000000 + uint32(i)*0x01000000, 10001 + 2*(2*i+j)})
			if scope == containmentPilot {
				return cells
			}
		}
	}
	return cells
}

// The contract describes all retained guards and at most one active lookup.
// nil active means guard-only. Lookup is for the original socket mark only;
// the native low-bit variant is always prohibited. No permissive fallback.
func containmentRows(scope containmentScope, active *containmentCell) ([]string, bool) {
	cells := containmentCells(scope)
	if len(cells) == 0 || active != nil && !slices.Contains(cells, *active) {
		return nil, false
	}
	rows := []string{"0: from all lookup local"}
	selector := func(c containmentCell, mark uint32) string {
		return fmt.Sprintf("from all to %s fwmark %#x iif lo", c.target.Addr(), mark)
	}
	if active != nil {
		rows = append(rows, "10000: "+selector(*active, active.mark)+" lookup "+active.iface)
	}
	for _, c := range cells {
		rows = append(rows,
			fmt.Sprintf("%d: %s prohibit", c.guard, selector(c, c.mark)),
			fmt.Sprintf("%d: %s prohibit", c.guard+1, selector(c, c.mark|1)))
	}
	return append(rows, "32766: from all lookup main"), true
}

// Exact expected rows, not an ownership receipt or evidence of packet egress.
// Never normalize unknown rules away; native grammar must be physically checked.
func containmentPolicy(raw string, scope containmentScope, active *containmentCell) bool {
	rows, ok := containmentRows(scope, active)
	return ok && validRead(NativeRead{true, raw}) && slices.Equal(nativeRows(raw), rows)
}

type containmentOutcome uint8

const (
	containmentOutside containmentOutcome = iota
	containmentProhibit
	containmentLookup
)

// Model ONLY the proposed overlay, not the kernel RPDB/local table or wire.
// Outside is not proof that a packet is allowed, denied or routed via WAN.
// A selected lookup can fail; the subsequent guard then terminates the lookup.
func containmentSelect(scope containmentScope, active *containmentCell, local bool, target netip.Addr, mark uint32) (containmentOutcome, string) {
	if _, ok := containmentRows(scope, active); !ok || !local {
		return containmentOutside, ""
	}
	for _, c := range containmentCells(scope) {
		if target != c.target.Addr() || mark != c.mark && mark != c.mark|1 {
			continue
		}
		if active != nil && *active == c && mark == c.mark {
			return containmentLookup, c.iface
		}
		return containmentProhibit, ""
	}
	return containmentOutside, ""
}
