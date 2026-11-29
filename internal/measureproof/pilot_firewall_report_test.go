package measureproof

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestPilotFirewallDiagnosticRedaction(t *testing.T) {
	r := pilotFirewallFixture(true)
	r.reads["cat /proc/net/ip6_tables_matches"] = "tcp\ncomment\ncomment\nunknown_module\n"
	r.reads["ip6tables -t filter -S"] += "-A OUTPUT -m comment --comment \"private-value\" -d 2001:db8::123 -j DROP\n"
	out, e := pilotFirewallReport(context.Background(), r)
	if e != nil || out.Listing != "stable" || out.OutputPolicy != "ACCEPT" ||
		out.OutputRules == nil || *out.OutputRules != 1 || out.SecurityTable != "listed" ||
		out.Matches != "stable" || out.TCPMatch != "registered" || out.CommentMatch != "registered" {
		t.Fatal(out, e)
	}
	raw, e := json.Marshal(out)
	if e != nil || strings.Contains(string(raw), "private-value") || strings.Contains(string(raw), "2001:db8") ||
		strings.Contains(string(raw), "unknown_module") || strings.Contains(string(raw), "fingerprint") {
		t.Fatal("unsafe report")
	}
}

func TestPilotMatchInventory(t *testing.T) {
	for _, tc := range []struct {
		raw string
		want pilotMatchInventory
		ok bool
	}{
		{"", pilotMatchInventory{}, true},
		{"tcp\n", pilotMatchInventory{tcp:true}, true},
		{"comment\ntcp\ncomment\n", pilotMatchInventory{true,true}, true},
		{"tcp6\ncomment_extra\n", pilotMatchInventory{}, true},
		{"tcp comment\n", pilotMatchInventory{}, false},
		{"tcp\x00", pilotMatchInventory{}, false},
		{"tcp\r\n", pilotMatchInventory{}, false},
		{"../tcp\n", pilotMatchInventory{}, false},
		{strings.Repeat("x",65), pilotMatchInventory{}, false},
		{strings.Repeat("x", (2<<20)+1), pilotMatchInventory{}, false},
	} {
		if got, ok := parsePilotMatchInventory(tc.raw); got != tc.want || ok != tc.ok {
			t.Fatal(got, ok, tc.want, tc.ok)
		}
	}
}

func TestPilotFirewallDiagnosticPartialAndDrift(t *testing.T) {
	const matches = "cat /proc/net/ip6_tables_matches"
	for _, kind := range []string{"absent_matches","missing_read","malformed_matches","changed_matches","changed_firewall","cancel"} {
		t.Run(kind,func(t *testing.T){
			r := pilotFirewallFixture(false)
			r.reads[matches] = "tcp\n"
			var reader EnvironmentReader = r
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch kind {
			case "absent_matches": r.reads[matches] = ""
			case "missing_read": delete(r.reads,matches)
			case "malformed_matches": r.reads[matches] = "secret invalid name\n"
			case "changed_matches": reader = &changingPilotReader{envReader:r,key:matches}
			case "changed_firewall": reader = &changingPilotReader{envReader:r,key:"ip6tables -t filter -S"}
			case "cancel": cancel()
			}
			out, e := pilotFirewallReport(ctx,reader)
			switch kind {
			case "absent_matches":
				if e!=nil || out.Listing!="stable" || out.Matches!="stable" ||
					out.TCPMatch!="not_listed" || out.CommentMatch!="not_listed" ||
					out.SecurityTable!="not_listed" || out.OutputRules==nil || *out.OutputRules!=0 { t.Fatal(out,e) }
			case "changed_firewall":
				if e==nil || out.Listing!="unverified" || out.OutputRules!=nil || out.OutputPolicy!="" || out.Matches!="stable" { t.Fatal(out,e) }
			case "cancel":
				if e==nil || len(r.calls)!=0 || out.Listing!="not_run" { t.Fatal(out,e,r.calls) }
			default:
				if e==nil || out.Listing!="stable" || out.Matches!="unverified" || out.TCPMatch!="" || out.CommentMatch!="" { t.Fatal(out,e) }
			}
		})
	}
}
