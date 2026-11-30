package firewall

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func containmentRequest(ip, mac, dest string, cap routing.IPv6Capability) routing.CapabilityRequest {
	return routing.CapabilityRequest{
		Assignment: routing.Assignment{IP: ip, MAC: mac, Destination: dest},
		Base: "wgc1", IPv6: cap,
	}
}

func TestContainmentPreviewExactRulesAndIsolation(t *testing.T) {
	in := routing.CapabilityInput{
		WAN4: "ppp0", WAN6: "ppp0",
		Devices: []routing.CapabilityRequest{
			containmentRequest("192.0.2.11", "02:00:00:00:00:ab", "wan", routing.IPv6Contain),
			containmentRequest("192.0.2.10", "02:00:00:00:00:10", "wgc2", routing.IPv6Forward),
			containmentRequest("192.0.2.12", "02:00:00:00:00:12", "wan", routing.IPv6Forward),
		},
	}
	lan := LAN{Interface: "br0", Local6: []string{"fd00:1::/64", "2001:db8:1::/64"}}
	got, err := PreviewIPv6Containment(in, lan)
	want := ContainmentPreview{
		ContainedMACs: []string{"02:00:00:00:00:AB"},
		FilterRules: [][]string{
			{"-i", "br0", "-m", "mac", "--mac-source", "02:00:00:00:00:AB", "-d", "2001:db8:1::/64", "-o", "br0", "-j", "RETURN"},
			{"-i", "br0", "-m", "mac", "--mac-source", "02:00:00:00:00:AB", "-d", "fd00:1::/64", "-o", "br0", "-j", "RETURN"},
			{"-i", "br0", "-m", "mac", "--mac-source", "02:00:00:00:00:AB", "-j", "DROP"},
		},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v / %v, want %+v", got, err, want)
	}
}

func TestContainmentPreviewStableOrderingAndRecovery(t *testing.T) {
	a := containmentRequest("192.0.2.10", "02:00:00:00:00:ab", "wan", routing.IPv6Contain)
	b := containmentRequest("192.0.2.11", "02:00:00:00:00:01", "wan", routing.IPv6Contain)
	in := routing.CapabilityInput{WAN4: "ppp0", Devices: []routing.CapabilityRequest{a,b}}
	lan := LAN{Interface: "br0"}
	first, err := PreviewIPv6Containment(in, lan)
	if err != nil || !reflect.DeepEqual(first.ContainedMACs, []string{"02:00:00:00:00:01","02:00:00:00:00:AB"}) || len(first.FilterRules) != 2 {
		t.Fatalf("unexpected preview %+v / %v", first, err)
	}
	in.Devices = []routing.CapabilityRequest{b,a}
	second, err := PreviewIPv6Containment(in, lan)
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("order changed %+v / %v", second, err)
	}
	in.WAN6 = "ppp0"
	in.Devices[1].IPv6 = routing.IPv6Forward
	one, err := PreviewIPv6Containment(in, lan)
	if err != nil || !reflect.DeepEqual(one.ContainedMACs, []string{"02:00:00:00:00:01"}) || len(one.FilterRules) != 1 {
		t.Fatalf("recovery scope changed %+v / %v", one, err)
	}
	in.Devices[0].IPv6 = routing.IPv6Forward
	none, err := PreviewIPv6Containment(in, lan)
	if err != nil || len(none.ContainedMACs) != 0 || len(none.FilterRules) != 0 {
		t.Fatalf("unexpected remaining containment %+v / %v", none, err)
	}
}

func TestContainmentPreviewRefusesInvalidScope(t *testing.T) {
	for _, name := range []string{"other_lan", "default_prefix", "duplicate_prefix", "host_bits", "multicast", "mapped", "ipv4_prefix", "bad_mac", "duplicate_mac", "vpn_contained", "missing_capability", "missing_wan4", "loopback"} {
		t.Run(name, func(t *testing.T) {
			d := containmentRequest("192.0.2.10", "02:00:00:00:00:10", "wan", routing.IPv6Contain)
			in := routing.CapabilityInput{WAN4: "ppp0", Devices: []routing.CapabilityRequest{d}}
			lan := LAN{Interface: "br0", Local6: []string{"2001:db8:1::/64"}}
			switch name {
			case "other_lan":
				lan.Interface = "br1"
			case "default_prefix":
				lan.Local6 = []string{"::/0"}
			case "duplicate_prefix":
				lan.Local6 = append(lan.Local6, lan.Local6[0])
			case "host_bits":
				lan.Local6 = []string{"2001:db8:1::1/64"}
			case "multicast":
				lan.Local6 = []string{"ff02::/64"}
			case "mapped":
				lan.Local6 = []string{"::ffff:192.0.2.0/120"}
			case "ipv4_prefix":
				lan.Local6 = []string{"192.0.2.0/24"}
			case "bad_mac":
				in.Devices[0].MAC = "invalid"
			case "duplicate_mac":
				in.Devices = append(in.Devices, containmentRequest("192.0.2.11", d.MAC, "wan", routing.IPv6Contain))
			case "vpn_contained":
				in.Devices[0].Destination = "wgc1"
			case "missing_capability":
				in.Devices[0].IPv6 = ""
			case "missing_wan4":
				in.WAN4 = ""
			case "loopback":
				in.WAN4 = "lo"
			}
			got, err := PreviewIPv6Containment(in, lan)
			if err == nil || len(got.ContainedMACs) != 0 || len(got.FilterRules) != 0 {
				t.Fatalf("invalid scope accepted %+v / %v", got, err)
			}
		})
	}
}

func TestContainmentPreviewNeverTouchesLegacyProjection(t *testing.T) {
	legacy := projection(t, "wan")
	lan := LAN{Interface: "br0", Local6: []string{"2001:db8:1::/64"}}
	before, err := Build(legacy, legacy, lan, "A")
	if err != nil { t.Fatal(err) }
	in := routing.CapabilityInput{WAN4: "ppp0", Devices: []routing.CapabilityRequest{
		containmentRequest("192.0.2.10", "02:00:00:00:00:10", "wan", routing.IPv6Contain),
	}}
	if _, err = PreviewIPv6Containment(in, lan); err != nil { t.Fatal(err) }
	after, err := Build(legacy, legacy, lan, "A")
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("legacy plan changed %+v / %v", after, err)
	}
}
