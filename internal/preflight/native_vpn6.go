package preflight

import (
	"fmt"
	"net/netip"
	"strings"
)

// NativeVPN6Shape describes only the exact native rule signatures observed
// on Merlin. This is neither a firewall interpreter nor a packet receipt.
// In particular earlier matches, other chains, offload and NAT semantics
// may prevent the expected behavior even if these signatures are present.
// The tunnel address must come from a separate current interface read.
func NativeVPN6Shape(filter, nat, iface string, addr netip.Addr) error {
	if len(iface) != 4 || !strings.HasPrefix(iface, "wgc") || iface[3] < '1' || iface[3] > '5' ||
		!addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !netip.MustParsePrefix("2000::/3").Contains(addr) {
		return fmt.Errorf("invalid native VPN6 scope")
	}
	if len(filter) == 0 || len(nat) == 0 || len(filter) > 2<<20 || len(nat) > 2<<20 {
		return fmt.Errorf("incomplete native VPN6 listings")
	}
	// Compare normalized whitespace only, not arbitrary equivalent syntax.
	// Unknown firmware signatures must be reviewed, never rewritten by Nexus.
	rows := func(raw string) []string {
		var out []string
		for _, line := range strings.Split(raw, "\n") {
			if v := strings.Join(strings.Fields(line), " "); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	unique := func(list []string, want string) int {
		index := -1
		for i, row := range list {
			if row == want {
				if index >= 0 {
					return -1
				}
				index = i
			}
		}
		return index
	}
	f, n := rows(filter), rows(nat)
	est := unique(f, "-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT")
	jump := unique(f, "-A FORWARD -j WGCF")
	accept := unique(f, "-A WGCF -o "+iface+" -j ACCEPT")
	drop := unique(f, "-A WGCF -i "+iface+" -j DROP")
	if unique(f, "-P FORWARD DROP") < 0 || unique(f, "-N WGCF") < 0 ||
		est < 0 || jump <= est || accept < 0 || drop <= accept {
		return fmt.Errorf("native VPN6 forwarding signature missing or changed")
	}
	masq := "-A POSTROUTING ! -s "+netip.PrefixFrom(addr, 128).String()+" -o "+iface+" -j MASQUERADE"
	if unique(n, "-P POSTROUTING ACCEPT") < 0 || unique(n, masq) < 0 {
		return fmt.Errorf("native VPN6 NAT signature missing or changed")
	}
	return nil
}
