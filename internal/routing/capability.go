package routing

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// IPv6Capability is explicit. Zero is invalid; a missing egress is never
// silently interpreted as permission to block or forward IPv6.
type IPv6Capability string

const (
	IPv6Forward IPv6Capability = "forward"
	IPv6Contain IPv6Capability = "contain_external"
)

// CapabilityRequest is desired policy for an already selected managed
// identity, NOT health evidence or permission to change the kernel.
type CapabilityRequest struct {
	Assignment
	Base string
	IPv6 IPv6Capability
}

type CapabilityInput struct {
	Devices []CapabilityRequest
	WAN4    string
	WAN6    string
}

// CapabilityRow is a preview only, deliberately distinct from KernelProjection
// and Assignment. Contained IPv6 has no synthetic egress or routing mark.
// Empty IPv4Override means the verified native Director base is intended.
type CapabilityRow struct {
	Assignment
	Base         string
	IPv4Override string
	IPv4Egress   string
	IPv6         IPv6Capability
	IPv6Egress   string
}

// PreviewCapabilities models a single destination per managed identity. It
// never constructs executable rules, accepts evidence or admits an apply.
// The existing Project and persisted schema retain their strict dual-stack
// contract until a separately verified transaction and journal are available.
func PreviewCapabilities(in CapabilityInput) ([]CapabilityRow, error) {
	assignments := make([]Assignment, 0, len(in.Devices))
	for _, d := range in.Devices {
		assignments = append(assignments, d.Assignment)
	}
	if err := validateAssignments(assignments); err != nil {
		return nil, err
	}
	rows := make([]CapabilityRow, 0, len(in.Devices))
	for _, d := range in.Devices {
		if !validPath(d.Base) || d.Base == "wan" {
			return nil, fmt.Errorf("invalid managed base for %s", d.IP)
		}
		if d.IPv6 != IPv6Forward && d.IPv6 != IPv6Contain {
			return nil, fmt.Errorf("explicit IPv6 capability required for %s", d.IP)
		}
		mac, _ := net.ParseMAC(d.MAC) // validated above
		row := CapabilityRow{Assignment: d.Assignment, Base: d.Base, IPv6: d.IPv6}
		row.MAC = strings.ToUpper(mac.String())
		row.IPv4Egress = d.Destination
		if d.Destination == "wan" {
			if !validWANInterface(in.WAN4) || in.WAN4 == "lo" {
				return nil, fmt.Errorf("native WAN IPv4 interface required")
			}
			row.IPv4Egress, row.IPv4Override = in.WAN4, "main"
			if d.IPv6 == IPv6Forward {
				if !validWANInterface(in.WAN6) || in.WAN6 == "lo" {
					return nil, fmt.Errorf("native WAN IPv6 interface required")
				}
				row.IPv6Egress = in.WAN6
			}
		} else {
			if d.IPv6 != IPv6Forward {
				return nil, fmt.Errorf("VPN must remain dual-stack")
			}
			row.IPv6Egress = d.Destination
			if d.Destination != d.Base {
				row.IPv4Override = d.Destination
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].IP < rows[j].IP })
	return rows, nil
}

// CapabilityChange identifies the exact affected identity for a future
// guarded transaction. It does not attest to observed containment or safety.
type CapabilityChange struct {
	Before CapabilityRow
	After  CapabilityRow
}

// DiffCapabilities handles stable inventory only. A changed mode, egress or
// destination is a real change even when the destination string is identical.
// Membership, MAC or Director-base changes belong to explicit intent handling.
func DiffCapabilities(before, after CapabilityInput) ([]CapabilityChange, error) {
	old, err := PreviewCapabilities(before)
	if err != nil {
		return nil, err
	}
	next, err := PreviewCapabilities(after)
	if err != nil {
		return nil, err
	}
	if len(old) != len(next) {
		return nil, fmt.Errorf("membership change requires intent reconciliation")
	}
	var changes []CapabilityChange
	for i, a := range old {
		b := next[i]
		if a.IP != b.IP || a.MAC != b.MAC || a.Base != b.Base {
			return nil, fmt.Errorf("identity or base change requires intent reconciliation")
		}
		if a != b {
			changes = append(changes, CapabilityChange{Before: a, After: b})
		}
	}
	return changes, nil
}
