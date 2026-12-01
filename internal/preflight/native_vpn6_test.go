package preflight

import (
	"net/netip"
	"strings"
	"testing"
)

func TestNativeVPN6Shape(t *testing.T) {
	filter := "-P FORWARD DROP\n-N WGCF\n-A FORWARD -j NWFF\n-A FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT\n-A FORWARD -j WGCF\n-A FORWARD -j DROP\n-A WGCF -o wgc1 -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n-A WGCF -o wgc1 -j ACCEPT\n-A WGCF -i wgc1 -j DROP\n-A WGCF -o wgc2 -j ACCEPT\n-A WGCF -i wgc2 -j DROP\n"
	nat := "-P POSTROUTING ACCEPT\n-A POSTROUTING ! -s 2001:db8::9/128 -o wgc2 -j MASQUERADE\n-A POSTROUTING ! -s 2001:db8::9/128 -o wgc1 -j MASQUERADE\n-A POSTROUTING -s fc00::/7 -o ppp0 -j MASQUERADE\n"
	addr := netip.MustParseAddr("2001:db8::9")
	for _, iface := range []string{"wgc1", "wgc2"} {
		if err := NativeVPN6Shape(filter, nat, iface, addr); err != nil {
			t.Fatal(iface, err)
		}
	}
	for _, tc := range []struct{
		name, filter, nat, iface string
		addr netip.Addr
	}{
		{"missing NAT", filter, "", "wgc1", addr},
		{"wrong NAT address", filter, nat, "wgc1", netip.MustParseAddr("2001:db8::8")},
		{"wrong NAT interface", filter, strings.ReplaceAll(nat, "-o wgc1", "-o ppp0"), "wgc1", addr},
		{"conditional NAT", filter, strings.ReplaceAll(nat, "-o wgc1 -j", "-o wgc1 -p tcp -j"), "wgc1", addr},
		{"duplicate NAT", filter, nat+"-A POSTROUTING ! -s 2001:db8::9/128 -o wgc1 -j MASQUERADE\n", "wgc1", addr},
		{"missing jump", strings.ReplaceAll(filter, "-A FORWARD -j WGCF\n", ""), nat, "wgc1", addr},
		{"conditional accept", strings.ReplaceAll(filter, "-o wgc1 -j ACCEPT", "-o wgc1 -p tcp -j ACCEPT"), nat, "wgc1", addr},
		{"missing inbound drop", strings.ReplaceAll(filter, "-A WGCF -i wgc1 -j DROP\n", ""), nat, "wgc1", addr},
		{"wrong order", strings.ReplaceAll(filter, "-A WGCF -o wgc1 -j ACCEPT\n-A WGCF -i wgc1 -j DROP", "-A WGCF -i wgc1 -j DROP\n-A WGCF -o wgc1 -j ACCEPT"), nat, "wgc1", addr},
		{"wrong policy", strings.ReplaceAll(filter, "-P FORWARD DROP", "-P FORWARD ACCEPT"), nat, "wgc1", addr},
		{"duplicate jump", filter+"-A FORWARD -j WGCF\n", nat, "wgc1", addr},
		{"native WAN", filter, nat, "ppp0", addr},
		{"link local", filter, nat, "wgc1", netip.MustParseAddr("fe80::1")},
		{"mapped IPv4", filter, nat, "wgc1", netip.MustParseAddr("::ffff:192.0.2.1")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := NativeVPN6Shape(tc.filter, tc.nat, tc.iface, tc.addr); err == nil {
				t.Fatal("accepted missing or changed signature")
			}
		})
	}
	// Signature recognition must not pretend to evaluate earlier matches.
	shadowed := strings.ReplaceAll(filter, "-A FORWARD -j WGCF", "-A FORWARD -o wgc1 -j DROP\n-A FORWARD -j WGCF")
	if err := NativeVPN6Shape(shadowed, nat, "wgc1", addr); err != nil {
		t.Fatal("signature is present even with a conflicting earlier row", err)
	}
}
