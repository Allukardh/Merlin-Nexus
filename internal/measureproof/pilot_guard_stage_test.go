package measureproof

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
)

func pilotStageFixture(t *testing.T) (pilotGuardStagePlan, string) {
	t.Helper()
	_, record := guardJournalFixture(t)
	scope := record.scope
	scope.local = netip.MustParseAddrPort("[2001:db8::2]:49152")
	base := pilotGuardChainFixture("", "", "", "", "")
	p, e := preparePilotGuardStageWith(scope, base, bytes.NewReader([]byte{1,0,0,0,0,0,0,0,0,0,0,0}))
	if e != nil || p.chain != fixturePilotGuardChain || !p.valid() {
		t.Fatal(e)
	}
	return p, base
}

func TestPilotGuardStagePlan(t *testing.T) {
	p, base := pilotStageFixture(t)
	chain := p.chain
	drop := "-A "+chain+" -j DROP\n"
	for _, tc := range []struct {
		raw string
		want pilotGuardStage
	}{
		{base,pilotStageAbsent},
		{pilotGuardChainFixture(chain,"","","",""),pilotStageCreated},
		{pilotGuardChainFixture(chain,drop,"","",""),pilotStagePopulated},
		{pilotGuardChainFixture(chain,drop,p.jump+"\n","",""),pilotStageAttached},
	}{
		got,e:=observePilotGuardStage(p,tc.raw)
		if e!=nil||got!=tc.want{t.Fatal(got,e,tc.want)}
	}
	for a:=pilotStageInvalid;a<=pilotStageAttached;a++{
		for b:=pilotStageInvalid;b<=pilotStageAttached;b++{
			want:=a>=pilotStageAbsent&&a<pilotStageAttached&&b==a+1
			if pilotGuardStageAdjacent(a,b)!=want{t.Fatal(a,b)}
		}
	}
}

func TestPilotGuardStageEntropyAndIntent(t *testing.T) {
	p, base := pilotStageFixture(t)
	for _, entropy := range [][]byte{nil, {1}, make([]byte,12)} {
		if v,e:=preparePilotGuardStageWith(p.intent.scope,base,bytes.NewReader(entropy));e==nil||v!=(pilotGuardStagePlan{}){t.Fatal("accepted bad entropy")}
	}
	if v,e:=preparePilotGuardStageWith(p.intent.scope,base,nil);e==nil||v!=(pilotGuardStagePlan{}){t.Fatal("nil entropy")}
	invalid:=p.intent.scope
	invalid.local=netip.AddrPort{}
	if v,e:=preparePilotGuardStageWith(invalid,base,bytes.NewReader(append([]byte{1},make([]byte,11)...)));e==nil||v!=(pilotGuardStagePlan{}){t.Fatal("invalid scope")}
	if v,e:=preparePilotGuardStageWith(p.intent.scope,pilotGuardChainFixture(p.chain,"","","",""),bytes.NewReader(append([]byte{2},make([]byte,11)...)));e==nil||v!=(pilotGuardStagePlan{}){t.Fatal("adopted prior partial")}
	// Real crypto/rand allocation, no native command or socket.
	if v,e:=preparePilotGuardStage(p.intent.scope,base);e!=nil||!v.valid(){t.Fatal("secure nonce unavailable",e)}
	for _, change:=range []func(*pilotGuardStagePlan){
		func(v *pilotGuardStagePlan){v.intent.phase=guardOwned},
		func(v *pilotGuardStagePlan){v.intent.token[0]++},
		func(v *pilotGuardStagePlan){v.intent.rule[0]++},
		func(v *pilotGuardStagePlan){v.intent.hook[0]++},
		func(v *pilotGuardStagePlan){v.intent.position++},
		func(v *pilotGuardStagePlan){v.filter=[32]byte{}},
		func(v *pilotGuardStagePlan){v.jump+=" "},
		func(v *pilotGuardStagePlan){v.chain="NXG_invalid"},
	}{
		v:=p;change(&v)
		if got,e:=observePilotGuardStage(v,base);e==nil||got!=pilotStageInvalid{t.Fatal("tampered plan")}
	}
}

func TestPilotGuardStageRefusesForeignAndDrift(t *testing.T) {
	p, base := pilotStageFixture(t)
	chain:=p.chain
	foreign,_:=pilotGuardChainName([12]byte{2})
	drop:="-A "+chain+" -j DROP\n"
	full:=pilotGuardChainFixture(chain,drop,p.jump+"\n","","")
	for _,raw:=range []string{
		pilotGuardChainFixture(foreign,"","","",""),
		pilotGuardChainFixture(foreign,"-A "+foreign+" -j DROP\n",fixturePilotGuardJump(foreign),"",""),
		pilotGuardChainFixture(chain,"",p.jump+"\n","",""),
		pilotGuardChainFixture(chain,drop,"",p.jump+"\n",""),
		pilotGuardChainFixture(chain,drop+drop,p.jump+"\n","",""),
		pilotGuardChainFixture(chain,drop,p.jump+"\n","","-A INPUT -j "+chain+"\n"),
		strings.Replace(full,"49152","49153",1),
		strings.Replace(full,"-A OUTPUT_DNS -j RETURN","-A OUTPUT_DNS -j DROP",1),
		strings.Replace(base,"-P INPUT ACCEPT","-P INPUT DROP",1),
		strings.Replace(pilotGuardChainFixture(chain,"","","",""),"-A OUTPUT_DNS -j RETURN","-A OUTPUT_DNS  -j RETURN",1),
		full+"\n",
	}{
		if got,e:=observePilotGuardStage(p,raw);e==nil||got!=pilotStageInvalid{t.Fatal("accepted drift/foreign",got)}
	}
}
