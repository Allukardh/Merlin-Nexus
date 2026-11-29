package measureproof

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func pilotFirewallFixture(security bool) *envReader {
	r := &envReader{reads: map[string]string{}}
	tables := []string{"filter", "mangle", "raw", "nat"}
	if security {
		tables = append(tables, "security")
	}
	r.reads["cat /proc/net/ip6_tables_names"] = strings.Join(tables, "\n")+"\n"
	for _, table := range tables {
		chains, _ := pilotBuiltinChains(table)
		var lines []string
		for _, chain := range chains {
			lines = append(lines, "-P "+chain+" ACCEPT")
		}
		r.reads["ip6tables -t "+table+" -S"] = strings.Join(lines, "\n")+"\n"
	}
	return r
}

func TestPilotFirewallProjectionPreservesRows(t *testing.T) {
	raw := "-P INPUT ACCEPT\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-N CUSTOM\n"+
		"-A OUTPUT -m comment --comment \"two words\" -j CUSTOM\n"+
		"-A CUSTOM -j RETURN\n-A OUTPUT  -j DROP\n"
	policy, rows, e := projectPilotFirewallTable("filter", raw)
	if e != nil || policy != "ACCEPT" || !slices.Equal(rows, []string{
		"-A OUTPUT -m comment --comment \"two words\" -j CUSTOM",
		"-A OUTPUT  -j DROP",
	}) {
		t.Fatal(policy, rows, e)
	}
}

func TestPilotFirewallProjectionRejectsMalformed(t *testing.T) {
	base := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
	for _, tc := range []struct{ name, raw string }{
		{"empty", ""},
		{"missing_hook", "-P INPUT ACCEPT\n-P OUTPUT ACCEPT\n"},
		{"duplicate_policy", base+"-P OUTPUT ACCEPT\n"},
		{"wrong_policy", strings.Replace(base,"OUTPUT ACCEPT","OUTPUT RETURN",1)},
		{"unknown_builtin", base+"-P NEW ACCEPT\n"},
		{"builtin_as_user", base+"-N OUTPUT\n"},
		{"duplicate_user", base+"-N NX\n-N NX\n"},
		{"undeclared_rule", base+"-A NX -j DROP\n"},
		{"bad_chain", base+"-N \"NX\"\n"},
		{"short_rule", base+"-A OUTPUT\n"},
		{"unknown_row", base+"-D OUTPUT -j DROP\n"},
		{"unclosed_quote", base+"-A OUTPUT -m comment --comment \"oops\n"},
		{"escaped_newline", base+"-A OUTPUT -m comment --comment abc\\\n"},
		{"control", base+"-A OUTPUT -j DROP\r\n"},
		{"nul", base+"\x00"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, rows, e := projectPilotFirewallTable("filter",tc.raw)
			if e == nil || p != "" || rows != nil { t.Fatal("invalid listing accepted") }
		})
	}
}

func TestPilotFirewallObservationInventoryAndFingerprint(t *testing.T) {
	for _, security := range []bool{false,true} {
		r := pilotFirewallFixture(security)
		v,e := observePilotFirewall(context.Background(),r)
		if e != nil || v.fingerprint == ([32]byte{}) || v.outputPolicy != "ACCEPT" || len(v.outputRows)!=0 { t.Fatal(v,e) }
		n := 0
		for _, call := range r.calls {
			if call == "ip6tables -t security -S" { n++ }
		}
		if security && n != 2 || !security && n != 0 { t.Fatal(n) }
		for _, table := range []string{"filter","mangle","raw","nat"} {
			changed := pilotFirewallFixture(security)
			changed.reads["ip6tables -t "+table+" -S"] += "-A OUTPUT -j DROP\n"
			w,e := observePilotFirewall(context.Background(),changed)
			if e != nil || w.fingerprint == v.fingerprint { t.Fatal(table,e) }
		}
	}
	r:=pilotFirewallFixture(false)
	r.reads["ip6tables -t filter -S"] += "-A OUTPUT -j DROP\n-A OUTPUT -j ACCEPT\n"
	a,e:=observePilotFirewall(context.Background(),r);if e!=nil{t.Fatal(e)}
	r.reads["ip6tables -t filter -S"]=strings.Replace(r.reads["ip6tables -t filter -S"],"-A OUTPUT -j DROP\n-A OUTPUT -j ACCEPT","-A OUTPUT -j ACCEPT\n-A OUTPUT -j DROP",1)
	b,e:=observePilotFirewall(context.Background(),r);if e!=nil||a.fingerprint==b.fingerprint{t.Fatal("order not bound",e)}
}

func TestPilotFirewallObservationRefusesDrift(t *testing.T) {
	for _, key := range []string{"cat /proc/net/ip6_tables_names","ip6tables -t filter -S","ip6tables -t nat -S","ip6tables -t security -S"} {
		r := &changingPilotReader{envReader:pilotFirewallFixture(true),key:key}
		if v,e:=observePilotFirewall(context.Background(),r);e==nil||v.fingerprint!=([32]byte{}){t.Fatal(key,e)}
	}
	for _, raw := range []string{"filter\nraw\nmangle","filter\nraw\nmangle\nnat\nunknown","filter\nraw\nmangle\nnat\nnat"} {
		r:=pilotFirewallFixture(false)
		r.reads["cat /proc/net/ip6_tables_names"]=raw
		if _,e:=observePilotFirewall(context.Background(),r);e==nil||len(r.calls)!=1{t.Fatal("invalid inventory queried",r.calls,e)}
	}
	r:=pilotFirewallFixture(true)
	delete(r.reads,"ip6tables -t security -S")
	if _,e:=observePilotFirewall(context.Background(),r);e==nil{t.Fatal("missing listing accepted")}
	r=pilotFirewallFixture(false)
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	if _,e:=observePilotFirewall(ctx,r);e==nil||len(r.calls)!=0{t.Fatal("canceled read")}
}
