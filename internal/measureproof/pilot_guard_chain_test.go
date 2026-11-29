package measureproof

import (
	"net/netip"
	"strings"
	"testing"
)

const fixturePilotGuardChain = "NXG_010000000000000000000000"

func pilotGuardChainFixture(chain, body, first, last, other string) string {
	base := "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N OUTPUT_DNS\n"
	if chain != "" {
		base += "-N "+chain+"\n"
	}
	return base + first + strings.Join(pilotDNSOutputRows(), "\n")+"\n"+last+
		"-A OUTPUT_DNS -j RETURN\n"+body+other
}

func fixturePilotGuardJump(chain string) string {
	return "-A OUTPUT -s 2001:db8::2/128 -d 2606:4700:4700::1111/128 ! -o wgc1 -p tcp -m tcp --sport 49152 --dport 443 -j "+chain+"\n"
}

func TestPilotGuardChainNonce(t *testing.T) {
	name, ok := pilotGuardChainName([12]byte{1})
	if !ok || name != fixturePilotGuardChain || len(name) != 28 || !validPilotGuardChainName(name) {
		t.Fatal(name, ok)
	}
	for _, bad := range []string{"", "NXG_", strings.ToLower(name), "NXG_000000000000000000000000", name+"0", strings.Replace(name,"01","GG",1), "NXG_A10000000000000000000000"} {
		if validPilotGuardChainName(bad) {
			t.Fatal("accepted invalid name")
		}
	}
	if _,ok := pilotGuardChainName([12]byte{});ok {t.Fatal("zero nonce")}
}

func TestPilotGuardChainObservation(t *testing.T) {
	chain := fixturePilotGuardChain
	jump := fixturePilotGuardJump(chain)
	drop := "-A "+chain+" -j DROP\n"
	base := pilotGuardChainFixture("","","","","")
	absent, e := projectPilotGuardChain(base)
	if e != nil || absent.state != pilotGuardChainAbsent || absent.hook == ([32]byte{}) ||
		absent.position != 1 || absent.rule != ([32]byte{}) || absent.token != ([32]byte{}) ||
		absent.local.IsValid() || absent.target.IsValid() {
		t.Fatal(absent.state,e)
	}
	for _, body := range []string{"",drop} {
		v,e:=projectPilotGuardChain(pilotGuardChainFixture(chain,body,"","",""))
		if e!=nil || v.state!=pilotGuardChainPartial || v.rule!=([32]byte{}) || v.token!=([32]byte{}) {t.Fatal(v.state,e)}
	}
	exact,e:=projectPilotGuardChain(pilotGuardChainFixture(chain,drop,jump,"",""))
	if e!=nil || exact.state!=pilotGuardChainExact || exact.hook!=absent.hook || exact.position!=1 ||
		exact.filter==absent.filter || exact.rule==([32]byte{}) || exact.token==([32]byte{}) ||
		exact.local!=netip.MustParseAddrPort("[2001:db8::2]:49152") ||
		exact.target!=containmentCells(containmentPilot)[0].target {t.Fatal(exact.state,e)}
	other,_:=pilotGuardChainName([12]byte{2})
	v,e:=projectPilotGuardChain(pilotGuardChainFixture(other,"-A "+other+" -j DROP\n",fixturePilotGuardJump(other),"",""))
	if e!=nil || v.state!=pilotGuardChainExact || v.token==exact.token || v.rule==exact.rule || v.hook!=exact.hook {t.Fatal(v.state,e)}
	changed,e:=projectPilotGuardChain(pilotGuardChainFixture(chain,drop,strings.Replace(jump,"49152","49153",1),"",""))
	if e!=nil||changed.state!=pilotGuardChainExact||changed.rule==exact.rule||changed.token!=exact.token||changed.local.Port()!=49153 {t.Fatal(changed.state,e)}
}

func TestPilotGuardChainRefusesConflicts(t *testing.T) {
	chain := fixturePilotGuardChain
	jump := fixturePilotGuardJump(chain)
	drop := "-A "+chain+" -j DROP\n"
	exact:=pilotGuardChainFixture(chain,drop,jump,"","")
	for _, tc:=range []struct{name,raw string}{
		{"late",pilotGuardChainFixture(chain,drop,"",jump,"")},
		{"duplicate",pilotGuardChainFixture(chain,drop,jump,jump,"")},
		{"empty_target_chain",pilotGuardChainFixture(chain,"",jump,"","")},
		{"extra_drop",pilotGuardChainFixture(chain,drop+drop,jump,"","")},
		{"foreign_chain_rule",pilotGuardChainFixture(chain,drop+"-A "+chain+" -j RETURN\n",jump,"","")},
		{"foreign_reference",pilotGuardChainFixture(chain,drop,jump,"","-A INPUT -j "+chain+"\n")},
		{"goto",strings.Replace(exact,"-j "+chain,"-g "+chain,1)},
		{"wrong_iface",strings.Replace(exact,"! -o wgc1","! -o wgc2",1)},
		{"no_negation",strings.Replace(exact,"! -o wgc1","-o wgc1",1)},
		{"mark_required",strings.Replace(exact,"--sport 49152","-m mark --mark 0x40000000 --sport 49152",1)},
		{"wrong_port",strings.Replace(exact,"--dport 443","--dport 53",1)},
		{"wrong_target",strings.Replace(exact,"2606:4700:4700::1111","2606:4700:4700::1001",1)},
		{"broad_source",strings.Replace(exact,"2001:db8::2/128","2001:db8::/64",1)},
		{"zero_port",strings.Replace(exact,"49152","0",1)},
		{"noncanonical_port",strings.Replace(exact,"49152","049152",1)},
		{"dns_changed",strings.Replace(exact,"--dport 53","--dport 54",1)},
		{"policy_changed",strings.Replace(exact,"-P OUTPUT ACCEPT","-P OUTPUT DROP",1)},
		{"extra_output",pilotGuardChainFixture(chain,drop,jump,"-A OUTPUT -j ACCEPT\n","")},
		{"dangling",pilotGuardChainFixture("","",jump,"","")},
		{"two_names",strings.Replace(exact,"-N "+chain+"\n","-N "+chain+"\n-N NXG_020000000000000000000000\n",1)},
		{"malformed_name",strings.ReplaceAll(exact,chain,"NXG_bad")},
		{"opaque_namespace",exact+"-A INPUT -m comment --comment \"NXG_unused\" -j ACCEPT\n"},
		{"unrecognized_output",pilotGuardChainFixture("","","-A OUTPUT -j DROP\n","","")},
	} {
		t.Run(tc.name,func(t *testing.T){
			v,e:=projectPilotGuardChain(tc.raw)
			if e==nil&&v.state!=pilotGuardChainConflict {t.Fatal(v.state)}
			if v.rule!=([32]byte{})||v.token!=([32]byte{}) {t.Fatal("conflict granted identity")}
		})
	}
}
