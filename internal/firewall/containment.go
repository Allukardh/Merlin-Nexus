package firewall

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// ContainmentPreview is deliberately not a Chain, Plan or live ownership
// receipt. FilterRules are proposed child-chain rule bodies only. A future
// composer must exclude ContainedMACs from owned IPv6 marking and routing,
// establish exact attachment order, and verify all postconditions before
// releasing the transition guard. No current driver accepts this type.
type ContainmentPreview struct {
	ContainedMACs []string
	FilterRules   [][]string
}

// PreviewIPv6Containment is a pure specification for the selected managed
// devices with explicitly contained IPv6. Only the initial br0 scope is
// supported. The caller must independently prove local-prefix ownership;
// syntax checks alone cannot establish that a prefix is directly connected.
//
// In the proposed filter/FORWARD child chain, RETURN for same-LAN local
// destinations leaves the native firewall in control. Everything else
// forwarded from a contained MAC is denied, not merely 2000::/3. Thus ULA,
// transition addresses and unexpected external egress are not loopholes.
// No INPUT, OUTPUT, L2, native policy or unmanaged-device changes are made.
func PreviewIPv6Containment(in routing.CapabilityInput, lan LAN) (ContainmentPreview, error) {
	var out ContainmentPreview
	local, err := containmentPrefixes(lan)
	if err != nil {
		return out, err
	}
	rows, err := routing.PreviewCapabilities(in)
	if err != nil {
		return out, err
	}
	for _, row := range rows {
		if row.IPv4Egress == lan.Interface || row.IPv6Egress == lan.Interface {
			return ContainmentPreview{}, fmt.Errorf("LAN cannot be external egress")
		}
		if row.IPv6 == routing.IPv6Contain {
			out.ContainedMACs = append(out.ContainedMACs, row.MAC)
		}
	}
	sort.Strings(out.ContainedMACs)
	for _, mac := range out.ContainedMACs {
		match := []string{"-i", lan.Interface, "-m", "mac", "--mac-source", mac}
		for _, prefix := range local {
			out.FilterRules = append(out.FilterRules, with(match, "-d", prefix, "-o", lan.Interface, "-j", "RETURN"))
		}
		out.FilterRules = append(out.FilterRules, with(match, "-j", "DROP"))
	}
	return out, nil
}

func containmentPrefixes(lan LAN) ([]string,error) {
	if lan.Interface != "br0" {
		return nil, fmt.Errorf("containment supports only the verified br0 scope")
	}
	local, err := prefixes(lan.Local6, false)
	if err != nil {
		return nil, err
	}
	for _, raw := range local {
		p := netip.MustParsePrefix(raw) // validated by prefixes
		if !p.Addr().IsGlobalUnicast() && !p.Addr().IsLinkLocalUnicast() {
			return nil, fmt.Errorf("local IPv6 exception must be unicast: %s", raw)
		}
	}
	return local,nil
}
