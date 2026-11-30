package routing

import "testing"

func capabilityDevice(ip, mac, base, dest string, mode IPv6Capability) CapabilityRequest {
	return CapabilityRequest{Assignment: Assignment{IP: ip, MAC: mac, Destination: dest}, Base: base, IPv6: mode}
}

func TestCapabilityPreviewExplicitWANContainment(t *testing.T) {
	d := capabilityDevice("192.0.2.10", "02:00:00:00:00:10", "wgc1", "wan", IPv6Contain)
	in := CapabilityInput{Devices: []CapabilityRequest{d}, WAN4: "ppp0"}
	got, err := PreviewCapabilities(in)
	if err != nil || len(got) != 1 || got[0].IPv4Override != "main" || got[0].IPv4Egress != "ppp0" || got[0].IPv6 != IPv6Contain || got[0].IPv6Egress != "" {
		t.Fatalf("unexpected preview: %+v / %v", got, err)
	}
	in.WAN6 = "ppp0"
	got, err = PreviewCapabilities(in)
	if err != nil || got[0].IPv6Egress != "" {
		t.Fatalf("contained family acquired egress: %+v / %v", got, err)
	}
	in.Devices[0].IPv6 = IPv6Forward
	got, err = PreviewCapabilities(in)
	if err != nil || got[0].IPv6Egress != "ppp0" {
		t.Fatalf("unexpected restored preview: %+v / %v", got, err)
	}
}

func TestCapabilityPreviewRejectsInvalidScope(t *testing.T) {
	for _, name := range []string{"missing_mode", "invalid_mode", "vpn_contain", "wan4_missing", "wan4_vpn", "wan4_lan", "wan4_loopback", "wan6_missing", "wan6_vpn", "bad_base", "bad_destination", "duplicate_ip", "duplicate_mac"} {
		t.Run(name, func(t *testing.T) {
			d := capabilityDevice("192.0.2.10", "02:00:00:00:00:10", "wgc1", "wan", IPv6Forward)
			in := CapabilityInput{Devices: []CapabilityRequest{d}, WAN4: "ppp0", WAN6: "ppp0"}
			switch name {
			case "missing_mode":
				in.Devices[0].IPv6 = ""
			case "invalid_mode":
				in.Devices[0].IPv6 = "unknown"
			case "vpn_contain":
				in.Devices[0].Destination, in.Devices[0].IPv6 = "wgc2", IPv6Contain
			case "wan4_missing":
				in.WAN4 = ""
			case "wan4_vpn":
				in.WAN4 = "wgc2"
			case "wan4_lan":
				in.WAN4 = "br0"
			case "wan4_loopback":
				in.WAN4 = "lo"
			case "wan6_missing":
				in.WAN6 = ""
			case "wan6_vpn":
				in.WAN6 = "wgc2"
			case "bad_base":
				in.Devices[0].Base = "wan"
			case "bad_destination":
				in.Devices[0].Destination = "wgc6"
			case "duplicate_ip":
				in.Devices = append(in.Devices, capabilityDevice(d.IP, "02:00:00:00:00:11", "wgc1", "wgc1", IPv6Forward))
			case "duplicate_mac":
				in.Devices = append(in.Devices, capabilityDevice("192.0.2.11", d.MAC, "wgc1", "wgc1", IPv6Forward))
			}
			if got, err := PreviewCapabilities(in); err == nil || got != nil {
				t.Fatalf("invalid input accepted: %+v / %v", got, err)
			}
		})
	}
}

func TestCapabilityDiffSameWANAndVPNIsolation(t *testing.T) {
	wan := capabilityDevice("192.0.2.10", "02:00:00:00:00:10", "wgc1", "wan", IPv6Forward)
	vpn := capabilityDevice("192.0.2.11", "02:00:00:00:00:ab", "wgc2", "wgc2", IPv6Forward)
	before := CapabilityInput{Devices: []CapabilityRequest{vpn, wan}, WAN4: "ppp0", WAN6: "ppp0"}
	wan.IPv6 = IPv6Contain
	after := CapabilityInput{Devices: []CapabilityRequest{wan, vpn}, WAN4: "ppp0"}
	for _, pair := range [][2]CapabilityInput{{before, after}, {after, before}} {
		got, err := DiffCapabilities(pair[0], pair[1])
		if err != nil || len(got) != 1 || got[0].Before.IP != wan.IP || got[0].Before.Destination != "wan" || got[0].After.Destination != "wan" || got[0].Before.IPv6 == got[0].After.IPv6 {
			t.Fatalf("same destination change not detected: %+v / %v", got, err)
		}
	}
	got, err := DiffCapabilities(after, after)
	if err != nil || len(got) != 0 {
		t.Fatalf("no-op: %+v / %v", got, err)
	}
	after.WAN6 = "ppp1" // blocked family has no egress to change
	got, err = DiffCapabilities(CapabilityInput{Devices: after.Devices, WAN4: "ppp0"}, after)
	if err != nil || len(got) != 0 {
		t.Fatalf("irrelevant blocked egress affected policy: %+v / %v", got, err)
	}
}

func TestCapabilityDiffIntentBoundaryAndEgress(t *testing.T) {
	d := capabilityDevice("192.0.2.10", "02:00:00:00:00:ab", "wgc1", "wan", IPv6Forward)
	before := CapabilityInput{Devices: []CapabilityRequest{d}, WAN4: "ppp0", WAN6: "ppp0"}
	for _, name := range []string{"membership", "mac", "ip", "base", "egress4", "egress6", "vpn_switch", "mac_case"} {
		t.Run(name, func(t *testing.T) {
			after := before
			after.Devices = append([]CapabilityRequest(nil), before.Devices...)
			switch name {
			case "membership":
				after.Devices = nil
			case "mac":
				after.Devices[0].MAC = "02:00:00:00:00:11"
			case "ip":
				after.Devices[0].IP = "192.0.2.11"
			case "base":
				after.Devices[0].Base = "wgc2"
			case "egress4":
				after.WAN4 = "ppp1"
			case "egress6":
				after.WAN6 = "ppp1"
			case "vpn_switch":
				after.Devices[0].Destination = "wgc2"
			case "mac_case":
				after.Devices[0].MAC = "02:00:00:00:00:AB"
			}
			got, err := DiffCapabilities(before, after)
			switch name {
			case "membership", "mac", "ip", "base":
				if err == nil || got != nil { t.Fatalf("intent change accepted: %+v / %v", got, err) }
			case "mac_case":
				if err != nil || len(got) != 0 { t.Fatalf("case-only change: %+v / %v", got, err) }
			default:
				if err != nil || len(got) != 1 { t.Fatalf("change missed: %+v / %v", got, err) }
			}
		})
	}
}
