package inventory

import (
	"strings"
	"testing"
)

const testDHCP = "<02:00:00:00:00:43>192.168.1.43>>Laptop<02:00:00:00:01:85>192.168.1.185>>PS5"
const testRules = "<1>Laptop>192.168.1.43>>WGC1<0>PS5>192.168.1.185>>WGC1"

func TestSourcesInitialAndDeviceEnable(t *testing.T) {
	reservations, err := ParseDHCPReservations(testDHCP)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := ParseVPNDirector(testRules)
	if err != nil {
		t.Fatal(err)
	}
	hosts, err := BuildHosts(rules, reservations)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 1 || hosts[0].MAC != "02:00:00:00:00:43" || hosts[0].Interface != "wgc1" {
		t.Fatalf("unexpected %+v", hosts)
	}
	rules, err = ParseVPNDirector(strings.Replace(testRules, "<0>PS5>", "<1>PS5>", 1))
	if err != nil {
		t.Fatal(err)
	}
	hosts, err = BuildHosts(rules, reservations)
	if err != nil {
		t.Fatal(err)
	}
	if len(hosts) != 2 {
		t.Fatalf("enable resulted in %+v", hosts)
	}
}
func TestDisableAndWAN(t *testing.T) {
	reservations, _ := ParseDHCPReservations(testDHCP)
	for _, raw := range []string{"<0>Laptop>192.168.1.43>>WGC1", "<1>Laptop>192.168.1.43>>WAN"} {
		rules, err := ParseVPNDirector(raw)
		if err != nil {
			t.Fatal(err)
		}
		hosts, err := BuildHosts(rules, reservations)
		if err != nil {
			t.Fatal(err)
		}
		if len(hosts) != 0 {
			t.Fatalf("unexpected host for %q: %+v", raw, hosts)
		}
	}
}
func TestRejectAmbiguities(t *testing.T) {
	reservations, _ := ParseDHCPReservations(testDHCP)
	cases := []string{
		"<1>Laptop>192.168.1.43>>WGC1<1>WAN>192.168.1.43>>WAN",
		"<1>Missing>192.168.1.99>>WGC1",
	}
	for _, raw := range cases {
		rules, err := ParseVPNDirector(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildHosts(rules, reservations); err == nil {
			t.Fatalf("must refuse %q", raw)
		}
	}
	for _, raw := range []string{
		"<1>CIDR>192.168.1.0/24>>WGC1",
		"<1>Exception>192.168.1.43>8.8.8.8>WGC1",
		"<1>Bad>192.168.1.43>>Unknown",
		"<1>Bad>192.168.1.43>>WGC1>extra",
		"",
	} {
		if _, err := ParseVPNDirector(raw); err == nil {
			t.Fatalf("must refuse VPN Director %q", raw)
		}
	}
	for _, raw := range []string{
		"<02:00:00:00:00:43>192.168.1.43<02:00:00:00:00:44>192.168.1.43",
		"<02:00:00:00:00:43>192.168.1.43<02:00:00:00:00:43>192.168.1.44",
		"<BAD>192.168.1.43",
	} {
		if _, err := ParseDHCPReservations(raw); err == nil {
			t.Fatalf("must refuse DHCP %q", raw)
		}
	}
}
