package measureproof

import (
	"context"
	"strings"
	"testing"
	"time"
)

func pilotInvariantFixture(shape pilotShape, guard bool) *envReader {
	r := pilotAuditFixture()
	p := pilotGuardPolicyFixture(shape, guard)
	for _, key := range []string{"ip -6 rule show","ip6tables -t filter -S"} {
		r.reads[key] = p.reads[key]
	}
	complete := pilotFirewallFixture(true)
	for _, key := range []string{"ip6tables -t raw -S","ip6tables -t nat -S","ip6tables -t security -S"} {
		r.reads[key] = complete.reads[key]
	}
	return r
}

func TestPilotGuardInvariantAcrossOverlays(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1000,0)
	base,e := observePilotGuardInvariant(ctx,pilotInvariantFixture(pilotBaseline,false),nativeClock(at))
	if e!=nil||base.baseline==([32]byte{})||base.current==([32]byte{})||base.at.IsZero(){t.Fatal(e)}
	for _, tc := range []struct{shape pilotShape; guard bool}{
		{pilotBaseOnly,false},{pilotGuardPair,false},{pilotActive,false},
		{pilotActive,true},{pilotGuardPair,true},
	}{
		r:=pilotInvariantFixture(tc.shape,tc.guard)
		got,e:=observePilotGuardInvariant(ctx,r,nativeClock(at.Add(time.Second)))
		if e!=nil||!samePilotGuardInvariant(base,got)||got.current==base.current||got.rpdb!=tc.shape{t.Fatal(tc,e)}
		for _, call:=range r.calls{
			if strings.Contains(call," route get ")||strings.Contains(call,"private-key")||strings.Contains(call,"preshared-keys")||strings.Contains(call," dump"){t.Fatal("unexpected read",call)}
		}
	}
	// The existing public/ordinary collector still refuses all overlays.
	r:=pilotInvariantFixture(pilotActive,true)
	if v,e:=readEnvironment(ctx,r,"wgc1",containmentCells(containmentPilot)[0].target,nativeClock(at));e==nil||v.valid{t.Fatal("ordinary reader admitted overlay")}
}

func TestPilotGuardInvariantChangesOutsideProjectedPolicy(t *testing.T) {
	ctx:=context.Background()
	at:=time.Unix(1000,0)
	base,e:=observePilotGuardInvariant(ctx,pilotInvariantFixture(pilotBaseline,false),nativeClock(at));if e!=nil{t.Fatal(e)}
	for _, tc:=range []struct{key string; change func(string)string}{
		{"ip -4 route show table main",func(s string)string{return s+"\n192.0.2.0/24 dev ppp0"}},
		{"ip -4 rule show",func(s string)string{return s+"\n100: from all lookup 100"}},
		{"ip -6 route show table local",func(s string)string{return s+"\nlocal 2001:db8::9 dev lo"}},
		{"ip -6 route show table main",func(s string)string{return s+"\n2001:db8:9::/64 dev ppp0"}},
		{"wg show wgc1 endpoints",func(s string)string{f:=strings.Fields(s);return f[0]+"\t192.0.2.123:51820"}},
		{"wg show wgc1 allowed-ips",func(s string)string{return strings.Replace(s,"0.0.0.0/0","192.0.2.0/24",1)}},
		{"ip6tables -t nat -S",func(s string)string{return s+"-A OUTPUT -j DROP\n"}},
		{"ip6tables -t security -S",func(s string)string{return s+"-A OUTPUT -j DROP\n"}},
		{"ip6tables -t raw -S",func(s string)string{return s+"-A OUTPUT -j DROP\n"}},
	}{
		r:=pilotInvariantFixture(pilotActive,true)
		old:=r.reads[tc.key];r.reads[tc.key]=tc.change(old)
		if old==r.reads[tc.key]{t.Fatal("fixture unchanged",tc.key)}
		got,e:=observePilotGuardInvariant(ctx,r,nativeClock(at.Add(time.Second)))
		if e!=nil||samePilotGuardInvariant(base,got)||got.baseline==base.baseline{t.Fatal(tc.key,e)}
	}
}

func TestPilotGuardInvariantRefusesAmbiguityAndDrift(t *testing.T) {
	ctx:=context.Background()
	at:=time.Unix(1000,0)
	for _, key:=range []string{"wg show wgc1 endpoints","wg show wgc1 allowed-ips","ip -4 route show table main","ip6tables -t filter -S","ip6tables -t nat -S","cat /proc/net/ip_tables_names"}{
		r:=&changingPilotReader{envReader:pilotInvariantFixture(pilotActive,true),key:key}
		if v,e:=observePilotGuardInvariant(ctx,r,nativeClock(at));e==nil||v!=(pilotGuardInvariant{}){t.Fatal(key,e)}
	}
	for _,kind:=range []string{"partial","unknown_rpdb","invalid_peer","missing_local","bad_inventory","wrong_guard_rpdb","cancel"}{
		r:=pilotInvariantFixture(pilotActive,true)
		c,cancel:=context.WithCancel(ctx)
		switch kind{
		case "partial":r.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(fixturePilotGuardChain,"","","","")
		case "unknown_rpdb":r.reads["ip -6 rule show"]+="999: from all lookup foreign\n"
		case "invalid_peer":r.reads["wg show wgc1 peers"]="bad"
		case "missing_local":delete(r.reads,"ip -6 route show table local")
		case "bad_inventory":r.reads["cat /proc/net/ip6_tables_names"]="filter\nmangle\nraw\n"
		case "wrong_guard_rpdb":r.reads["ip -6 rule show"]=pilotInvariantFixture(pilotBaseline,false).reads["ip -6 rule show"]
		case "cancel":cancel()
		}
		v,e:=observePilotGuardInvariant(c,r,nativeClock(at));cancel()
		if e==nil||v!=(pilotGuardInvariant{}){t.Fatal(kind,e)}
	}
}
