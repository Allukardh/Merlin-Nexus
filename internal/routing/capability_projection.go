package routing

import (
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
)

// CapabilityProjection is a canonical offline policy preview. Its identity
// coverage comes from ALL managed rows, not just routed IPv6 targets.
// Private fields prevent callers from constructing a partial projection.
// It is not a KernelProjection, persisted record or admission receipt.
type CapabilityProjection struct {
	ready bool
	rows []CapabilityRow
	targets []ipv6.Target
}

// CapabilityComponents is a detached copy for preview consumers. Mutating
// it cannot modify the canonical projection. Never feed these partial family
// components into the legacy native executor.
type CapabilityComponents struct {
	Managed []CapabilityRow
	IPv4Overrides map[string]string
	IPv4ExpectedEgress map[string]string
	RoutedIPv6 []ipv6.Target
	ContainedIPv6 []Assignment
}

func ProjectCapabilities(in CapabilityInput) (CapabilityProjection, error) {
	rows, err := PreviewCapabilities(in)
	if err != nil {
		return CapabilityProjection{}, err
	}
	var hosts []inventory.Host
	for _, row := range rows {
		if row.IPv6 == IPv6Forward {
			hosts = append(hosts, inventory.Host{IPv4:row.IP, MAC:row.MAC, Interface:row.Destination})
		}
	}
	targets, err := ipv6.BuildEffectiveTargets(hosts, in.WAN6)
	if err != nil {
		return CapabilityProjection{}, err
	}
	return CapabilityProjection{ready:true, rows:rows, targets:targets}, nil
}

// Components refuses an uninitialized projection, including the zero value.
// A successfully constructed empty inventory is explicit and valid as preview.
func (p CapabilityProjection) Components() (CapabilityComponents, error) {
	if !p.ready {
		return CapabilityComponents{}, fmt.Errorf("uninitialized capability projection")
	}
	out := CapabilityComponents{
		Managed: append([]CapabilityRow(nil), p.rows...),
		IPv4Overrides: map[string]string{},
		IPv4ExpectedEgress: map[string]string{},
		RoutedIPv6: append([]ipv6.Target(nil), p.targets...),
	}
	for _, row := range p.rows {
		out.IPv4ExpectedEgress[row.IP] = row.IPv4Egress
		if row.IPv4Override != "" {
			out.IPv4Overrides[row.IP] = row.IPv4Override
		}
		if row.IPv6 == IPv6Contain {
			out.ContainedIPv6 = append(out.ContainedIPv6, row.Assignment)
		}
	}
	return out, nil
}
