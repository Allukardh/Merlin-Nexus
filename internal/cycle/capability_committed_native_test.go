package cycle

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Build observed tables from the fixture's active committed record only.
// No transaction is supplied to the actual unchanged-policy inspector.
func committedNativeFixture(t *testing.T)(runtime.CapabilityRecord,MetadataGate,config.AdaptiveProfile,*capabilityNativeFake,*capabilityNativeFiles){
	t.Helper()
	j,g,p,f,files:=capabilityNativeFixture(t,true)
	r,e:=runtime.DecodeCapabilityRecord(j.After);if e!=nil{t.Fatal(e)}
	f.raw[2],f.raw[3],f.raw[4]="-P FORWARD ACCEPT\n","-P FORWARD ACCEPT\n","-P PREROUTING ACCEPT\n"
	for i,c:=range r.Chains{
		k:=i+2
		f.raw[k]+="-N "+c.Name+"\n"
		for _,row:=range c.Rules{f.raw[k]+="-A "+c.Name+" "+strings.Join(row," ")+"\n"}
		f.raw[k]+="-A "+c.Parent+" -j "+c.Name+"\n-A "+c.Parent+" -j RETURN\n"
	}
	f.calls=0;f.discoveries=0
	return r,g,p,f,files
}
func TestCommittedCapabilityNativeScopeNoJournal(t *testing.T){
	r,g,p,f,_:=committedNativeFixture(t)
	got,e:=g.inspectCommittedCapabilityScopeLocked(context.Background(),p,r)
	if e!=nil||got.ActiveSide!="committed"||got.BootID!=r.BootID||got.IntentFingerprint!=r.IntentFingerprint||got.captureDigest==([32]byte{})||f.discoveries!=2{t.Fatal(got,e,f.discoveries)}
	// Reappearing WAN6 default does not silently change containment.
	f.values["ip -6 route show table main"]="default dev ppp0\n2001:db8:1::/64 dev br0 proto kernel"
	next,e:=g.inspectCommittedCapabilityScopeLocked(context.Background(),p,r)
	if e!=nil||next.captureDigest==got.captureDigest{t.Fatal(next,e)}
}
func TestCommittedCapabilityNativeScopeRejectsUnownedOrChangedPolicy(t *testing.T){
	for _,name:=range []string{"boot","base","lan","guard","retired","foreign_reference","order","chain_body","mark_conflict","extra_rule","kernel_drift","native_drift","legacy_hook","profile"}{
		t.Run(name,func(t *testing.T){
			r,g,p,f,files:=committedNativeFixture(t)
			switch name{
			case "boot":files.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "base":f.raw[0]=strings.Replace(f.raw[0],"10001: from 192.0.2.10 lookup wgc1","10001: from 192.0.2.10 lookup wgc2",1)
			case "lan":f.values["ip -6 route show table main"]="2001:db8:2::/64 dev br0 proto kernel"
			case "guard":f.raw[2]+="-N NX4TX\n"
			case "retired":f.raw[3]+="-N NX6FA\n"
			case "foreign_reference":f.raw[2]+="-A FORWARD -j NXUNKNOWN\n"
			case "order":f.raw[2]=strings.Replace(f.raw[2],"-A FORWARD -j "+r.Chains[0].Name,"-A FORWARD -j RETURN\n-A FORWARD -j "+r.Chains[0].Name,1)
			case "chain_body":f.raw[2]+="-A "+r.Chains[0].Name+" -j DROP\n"
			case "mark_conflict":f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x10000/0xf0000\n"
			case "extra_rule":f.raw[1]+="12101: from all fwmark 0x10000/0xf0000 lookup wgc1\n"
			case "kernel_drift":f.capabilityKernelFake.drift=true
			case "native_drift":f.drift=true
			case "legacy_hook":files.hook="mwg6"
			case "profile":p,_=config.Adaptive("performance")
			}
			got,e:=g.inspectCommittedCapabilityScopeLocked(context.Background(),p,r)
			if e==nil||got!=(capabilityNativeScope{}){t.Fatal(fmt.Sprintf("%s: %+v / %v",name,got,e))}
		})
	}
}
