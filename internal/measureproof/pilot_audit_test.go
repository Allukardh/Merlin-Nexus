package measureproof

import (
	"context"
	"strings"
	"testing"
	"time"
)

func pilotAuditFixture() *envReader {
	r := nativeFixture("wgc1")
	r.reads["cat /proc/net/ip6_tables_names"] = "security\nnat\nraw\nmangle\nfilter\n"
	r.reads["cat /proc/net/ip_tables_names"] = "raw\nnat\nmangle\nfilter\n"
	r.reads["ip -6 route show table local"] = "local 2001:db8::2 dev wgc1 proto kernel metric 0\nmulticast ff00::/8 dev wgc1 metric 256"
	r.reads["ip6tables -t nat -S"] = "-P OUTPUT ACCEPT"
	r.reads["ip6tables -t security -S"] = "-P OUTPUT ACCEPT"
	for _, mark := range []string{"0", "0x40000000", "0x40000001"} {
		r.reads["ip -6 route get 2606:4700:4700::1111 mark "+mark] = "2606:4700:4700::1111 from :: dev ppp0 src 2001:db8::1 mark " + mark
	}
	return r
}

func TestPilotAuditStable(t *testing.T) {
	r := pilotAuditFixture()
	v, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0)))
	if e != nil || v.digest == ([32]byte{}) || v.at.IsZero() {
		t.Fatal(v, e)
	}
	for _, k := range []string{"ip -6 route show table local", "ip6tables -t nat -S", "ip6tables -t security -S", "ip -6 route get 2606:4700:4700::1111 mark 0x40000001"} {
		n := 0
		for _, call := range r.calls {
			if call == k {
				n++
			}
		}
		if n != 2 {
			t.Fatal(k, n)
		}
	}
}

func TestPilotAuditRejectsMissingAndConflicting(t *testing.T) {
	for _, tc := range []struct{ key, replacement string }{
		{"ip -6 route show table local", "local 2606:4700:4700::1111 dev lo"},
		{"ip -6 route show table local", "unrecognized"},
		{"ip6tables -t nat -S", ""},
		{"ip6tables -t security -S", ""},
		{"ip -6 route get 2606:4700:4700::1111 mark 0x40000001", "2606:4700:4700::1111 dev wgc1 src 2001:db8::2"},
		{"ip -6 route get 2606:4700:4700::1111 mark 0x40000000", "2606:4700:4700::1111 dev ppp0 src 2001:db8::9"},
		{"ip -6 rule show", "0: from all lookup local\n10001: from all prohibit\n32766: from all lookup main"},
		{"wg show all fwmark", "wgc1 0x40000001"},
	} {
		r := pilotAuditFixture()
		if tc.replacement == "" {
			delete(r.reads, tc.key)
		} else {
			r.reads[tc.key] = tc.replacement
		}
		if v, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0))); e == nil || v.digest != ([32]byte{}) {
			t.Fatal(tc.key, v, e)
		}
	}
}

type changingPilotReader struct {
	*envReader
	key string
	n   int
}

func (r *changingPilotReader) Run(ctx context.Context, name string, args ...string) (string, error) {
	s, e := r.envReader.Run(ctx, name, args...)
	if name+" "+strings.Join(args, " ") == r.key {
		r.n++
		if r.n > 1 {
			s += "\n-P INPUT ACCEPT"
		}
	}
	return s, e
}

func TestPilotAuditDriftAndCancellation(t *testing.T) {
	for _, key := range []string{"ip6tables -t security -S", "ip6tables -t nat -S", "ip6tables -t filter -S", "cat /proc/net/ip_tables_names"} {
		r := &changingPilotReader{envReader: pilotAuditFixture(), key: key}
		if _, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0))); e == nil {
			t.Fatal(key)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := pilotAuditFixture()
	if _, e := auditPilot(ctx, r, nativeClock(time.Unix(1000, 0))); e == nil || len(r.calls) != 0 {
		t.Fatal(e, r.calls)
	}
}

func TestPilotAuditMissingTableStopsBeforeQueries(t *testing.T) {
	for _, raw := range []string{"filter\nmangle\nraw", "filter\nmangle\nraw\nnat\nsecurity\nunknown", "filter\nmangle\nraw\nnat\nsecurity\nsecurity", ""} {
		r := pilotAuditFixture()
		r.reads["cat /proc/net/ip6_tables_names"] = raw
		if _, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0))); e == nil || len(r.calls) != 1 {
			t.Fatal(e, r.calls)
		}
	}
	r := &changingPilotReader{envReader: pilotAuditFixture(), key: "cat /proc/net/ip6_tables_names"}
	if _, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0))); e == nil {
		t.Fatal("changed inventory admitted")
	}
}

func TestPilotAuditObservedMerlinInventory(t *testing.T) {
	r := pilotAuditFixture()
	r.reads["cat /proc/net/ip6_tables_names"] = "nat\nraw\nmangle\nfilter\n"
	delete(r.reads, "ip6tables -t security -S")
	v, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0)))
	if e != nil || v.digest == ([32]byte{}) {
		t.Fatal(v, e)
	}
	for _, call := range r.calls {
		if call == "ip6tables -t security -S" {
			t.Fatal("queried unloaded table")
		}
	}
	full := pilotAuditFixture()
	w, e := auditPilot(context.Background(), full, nativeClock(time.Unix(1000, 0)))
	if e != nil || w.digest == v.digest {
		t.Fatal("inventory not bound", e)
	}
}
func TestPilotAuditInvalidIPv4Inventory(t *testing.T) {
	for _, raw := range []string{"raw\nnat\nfilter", "raw\nnat\nmangle\nfilter\nunknown", "raw\nnat\nmangle\nfilter\nfilter", ""} {
		r := pilotAuditFixture()
		r.reads["cat /proc/net/ip_tables_names"] = raw
		if _, e := auditPilot(context.Background(), r, nativeClock(time.Unix(1000, 0))); e == nil || len(r.calls) != 2 {
			t.Fatal(e, r.calls)
		}
	}
}
