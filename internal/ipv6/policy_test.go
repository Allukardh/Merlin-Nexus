package ipv6

import (
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

func TestTargetMapping(t *testing.T) {
	input := []inventory.Host{
		{IPv4: "192.0.2.55", MAC: "02:00:00:00:00:55", Interface: "wgc5"},
		{IPv4: "192.0.2.11", MAC: "02:00:00:00:00:11", Interface: "wgc1"},
	}
	targets, err := BuildTargets(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Priority != 12101 || targets[1].Priority != 12105 {
		t.Fatalf("unexpected targets %+v", targets)
	}
	if targets[0].MarkString() != "0x10000/0xf0000" {
		t.Fatal(targets[0].MarkString())
	}
	if x := strings.Join(targets[0].GuardArgs("MWG6FA", "br0"), " "); !strings.Contains(x, "! -o wgc1 -j DROP") {
		t.Fatalf("wrong egress protection: %s", x)
	}
}
func TestRejectDuplicateMAC(t *testing.T) {
	_, err := BuildTargets([]inventory.Host{
		{IPv4: "192.0.2.1", MAC: "02:00:00:00:00:55", Interface: "wgc1"},
		{IPv4: "192.0.2.2", MAC: "02:00:00:00:00:55", Interface: "wgc2"},
	})
	if err == nil {
		t.Fatal("must reject duplicate MAC identity")
	}
}
func TestRejectInvalidTunnel(t *testing.T) {
	for _, w := range []string{"wgc0", "wgc6", "ovpnc1", "WAN", "wgc-a"} {
		_, err := BuildTargets([]inventory.Host{{IPv4: "192.0.2.1", MAC: "02:00:00:00:00:01", Interface: w}})
		if err == nil {
			t.Fatalf("accepted %s", w)
		}
	}
}
