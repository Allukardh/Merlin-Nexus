package measureproof

import (
	"context"
	"strings"
	"testing"
)

func pilotGuardPolicyFixture(shape pilotShape, guarded bool) *envReader {
	r := pilotFirewallFixture(false)
	native := nativeFixture("wgc1")
	for _, key := range []string{"cat /proc/sys/kernel/random/boot_id", "ip -6 addr show dev wgc1"} {
		r.reads[key] = native.reads[key]
	}
	c := containmentCells(containmentPilot)[0]
	rows, _ := containmentRows(containmentPilot, nil)
	switch shape {
	case pilotBaseline:
		rows = []string{rows[0], rows[3]}
	case pilotBaseOnly:
		rows = []string{rows[0], rows[1], rows[3]}
	case pilotActive:
		rows, _ = containmentRows(containmentPilot, &c)
	}
	r.reads["ip -6 rule show"] = strings.Join(rows, "\n")+"\n"
	chain := fixturePilotGuardChain
	filter := pilotGuardChainFixture("","","","","")
	if guarded {
		filter = pilotGuardChainFixture(chain,"-A "+chain+" -j DROP\n",fixturePilotGuardJump(chain),"","")
	}
	r.reads["ip6tables -t filter -S"] = filter
	return r
}

func TestPilotGuardPolicyProjection(t *testing.T) {
	ctx := context.Background()
	base,e:=observePilotGuardPolicy(ctx,pilotGuardPolicyFixture(pilotBaseline,false))
	if e!=nil||base.baseline==([32]byte{})||base.current==([32]byte{})||base.index!=17||base.guard.state!=pilotGuardChainAbsent {t.Fatal(e,base)}
	for _, tc:=range []struct{shape pilotShape; guard bool}{
		{pilotBaseOnly,false},{pilotGuardPair,false},{pilotActive,false},
		{pilotActive,true},{pilotGuardPair,true},
	}{
		v,e:=observePilotGuardPolicy(ctx,pilotGuardPolicyFixture(tc.shape,tc.guard))
		if e!=nil||v.baseline!=base.baseline||v.current==base.current||v.rpdb!=tc.shape {t.Fatal(tc,e)}
		if tc.guard!=(v.guard.state==pilotGuardChainExact){t.Fatal(tc,v.guard.state)}
	}
	for _, shape:=range []pilotShape{pilotBaseline,pilotBaseOnly}{
		if v,e:=observePilotGuardPolicy(ctx,pilotGuardPolicyFixture(shape,true));e==nil||v!=(pilotGuardPolicyEvidence{}){t.Fatal(shape,e)}
	}
}

func TestPilotGuardPolicyPreservesUnrelatedBytes(t *testing.T) {
	ctx:=context.Background()
	base,e:=observePilotGuardPolicy(ctx,pilotGuardPolicyFixture(pilotBaseline,false));if e!=nil{t.Fatal(e)}
	for _, tc:=range []struct{key,from,to string}{
		{"ip6tables -t filter -S","-A OUTPUT_DNS -j RETURN","-A OUTPUT_DNS -j DROP"},
		{"ip6tables -t filter -S","-P INPUT ACCEPT","-P INPUT DROP"},
		{"ip6tables -t filter -S","-A OUTPUT_DNS -j RETURN","-A OUTPUT_DNS  -j RETURN"},
		{"ip6tables -t raw -S","-P OUTPUT ACCEPT","-P OUTPUT DROP"},
		{"ip6tables -t mangle -S","-P OUTPUT ACCEPT","-P OUTPUT DROP"},
		{"ip6tables -t nat -S","-P OUTPUT ACCEPT","-P OUTPUT DROP"},
		{"cat /proc/net/ip6_tables_names","filter\nmangle","mangle\nfilter"},
		{"ip -6 rule show","0: from all","0:  from all"},
		{"ip -6 addr show dev wgc1","17:","18:"},
		{"ip -6 addr show dev wgc1","100sec","99sec"},
	}{
		r:=pilotGuardPolicyFixture(pilotActive,true)
		old:=r.reads[tc.key]
		r.reads[tc.key]=strings.Replace(old,tc.from,tc.to,1)
		if old==r.reads[tc.key]{t.Fatal("fixture did not change",tc.key)}
		v,e:=observePilotGuardPolicy(ctx,r)
		if e!=nil||v.baseline==base.baseline{t.Fatal(tc.key,e)}
	}
}

func TestPilotGuardPolicyRefusesIncompleteAndDrift(t *testing.T) {
	ctx:=context.Background()
	for _, key:=range []string{"ip6tables -t filter -S","ip6tables -t nat -S","cat /proc/net/ip6_tables_names","ip -6 rule show","cat /proc/sys/kernel/random/boot_id","ip -6 addr show dev wgc1"}{
		r:=&changingPilotReader{envReader:pilotGuardPolicyFixture(pilotActive,true),key:key}
		if v,e:=observePilotGuardPolicy(ctx,r);e==nil||v!=(pilotGuardPolicyEvidence{}){t.Fatal(key,e)}
	}
	for _, kind:=range []string{"partial","duplicate","unknown_rule","missing_read","cancel"}{
		r:=pilotGuardPolicyFixture(pilotActive,true)
		c,cancel:=context.WithCancel(ctx)
		switch kind{
		case "partial":r.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(fixturePilotGuardChain,"","","","")
		case "duplicate":r.reads["ip6tables -t filter -S"]+=fixturePilotGuardJump(fixturePilotGuardChain)
		case "unknown_rule":r.reads["ip -6 rule show"]+="999: from all lookup foreign\n"
		case "missing_read":delete(r.reads,"ip6tables -t filter -S")
		case "cancel":cancel()
		}
		v,e:=observePilotGuardPolicy(c,r)
		cancel()
		if e==nil||v!=(pilotGuardPolicyEvidence{}){t.Fatal(kind,e)}
	}
}
