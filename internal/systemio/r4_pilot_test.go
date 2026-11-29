package systemio

import (
	"context"
	"errors"
	"testing"
)

func TestR4PilotAllowlist(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		ok   bool
	}{
		{"cat", []string{"/proc/net/ip6_tables_names"}, true},
		{"cat", []string{"/proc/net/ip_tables_names"}, true},
		{"cat", []string{"/proc/net/ip6_tables_names", "/etc/passwd"}, false},
		{"ip", []string{"-6", "route", "show", "table", "local"}, true},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0"}, true},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0", "oif", "wgc1"}, true},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0", "oif", "ppp0"}, false},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x40000000", "oif", "wgc1"}, false},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x40000000"}, true},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x40000001"}, true},
		{"ip", []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0x41000000"}, false},
		{"ip", []string{"-6", "route", "get", "2001:4860:4860::8888", "mark", "0"}, false},
		{"ip", []string{"-6", "route", "show", "table", "wgc2"}, false},
		{"ip", []string{"-6", "addr", "show", "dev", "wgc2"}, false},
		{"ip", []string{"-6", "rule", "add", "pref", "10001"}, false},
		{"wg", []string{"show", "wgc1", "public-key"}, true},
		{"wg", []string{"show", "wgc2", "public-key"}, false},
		{"wg", []string{"show", "wgc1", "private-key"}, false},
		{"ip6tables", []string{"-t", "nat", "-S"}, true},
		{"ip6tables", []string{"-t", "security", "-S"}, true},
		{"ip6tables", []string{"-t", "filter", "-F"}, false},
		{"sh", []string{"-c", "ip -6 rule show"}, false},
	} {
		if r4PilotAllowed(tc.name, tc.args) != tc.ok {
			t.Fatal(tc)
		}
		if !tc.ok {
			if _, e := (R4PilotRunner{}).Run(context.Background(), tc.name, tc.args...); !errors.Is(e, errDiagnosticRefused) {
				t.Fatal(tc, e)
			}
		}
	}
}
