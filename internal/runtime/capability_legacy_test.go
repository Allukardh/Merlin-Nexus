package runtime

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func legacyCapabilityFixture(t *testing.T) Record {
	t.Helper()
	r:=record(t)
	r.ProfileFingerprint=strings.Repeat("b",64)
	r.Preferred=map[string]string{"192.0.2.10":"wgc1"}
	return r
}

func TestLegacyCapabilityBridgeBindsActualRecord(t *testing.T) {
	r:=legacyCapabilityFixture(t)
	before,err:=LegacyCapabilityInput(r)
	if err!=nil || len(before.Devices)!=1 || before.Devices[0].IPv6!=routing.IPv6Forward ||
		before.Devices[0].Base!="wgc1" || before.WAN4!="ppp0" || before.WAN6!="ppp0" {
		t.Fatalf("unexpected legacy policy %+v / %v",before,err)
	}
	after:=before
	after.Devices=append([]routing.CapabilityRequest(nil),before.Devices...)
	after.Devices[0].IPv6=routing.IPv6Contain
	after.WAN6=""
	raw,err:=EncodeLegacyCapabilityTransition(r,after,110,120)
	if err!=nil { t.Fatal(err) }
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil { t.Fatal(err) }
	digest,err:=Digest(r)
	if err!=nil { t.Fatal(err) }
	if e.Request.Binding.BeforeDigest!=digest || e.Request.Binding.LastSampleUnix!=r.LastSampleUnix ||
		e.Request.Binding.ProfileFingerprint!=r.ProfileFingerprint || e.Request.Binding.BootID!=r.BootID ||
		e.Request.Binding.IntentFingerprint!=r.IntentFingerprint || e.Preview.Action!="guarded_change" ||
		len(e.Preview.After.ContainedIPv6)!=1 || len(e.Preview.AfterLedger.IPv6)!=0 ||
		!reflect.DeepEqual(e.Preview.BeforeFirewall.FinalIPv6,r.Kernel.Chains[1].Rules) {
		t.Fatalf("incorrect bridge %+v",e)
	}
	if r.Projection.IPv6Targets[0].Egress!="ppp0" || len(r.Kernel.Ledger.IPv6)!=1 { t.Fatal("prior mutated") }
}

func TestLegacyCapabilityBridgeRefusesMissingMetadataAndDrift(t *testing.T) {
	for _,name:=range []string{"missing_metadata","missing_preference","invalid_schema","bad_chain","wrong_mark","idle","loopback","noncanonical_target","wrong_lan"} {
		t.Run(name,func(t *testing.T){
			r:=legacyCapabilityFixture(t)
			switch name {
			case "missing_metadata":r.Preferred=nil;r.ProfileFingerprint=""
			case "missing_preference":r.Preferred=nil
			case "invalid_schema":r.Schema=2
			case "bad_chain":r.Kernel.Chains[0].Rules=nil
			case "wrong_mark":r.Projection.IPv6Targets[0].Mark=0
			case "idle":r.Idle=true
			case "loopback":r.Projection.IPv6Targets[0].Egress="lo"
			case "noncanonical_target":
				r.Projection.IPv6Targets[0].MAC="02:00:00:00:00:AB"
				r.Kernel.Assignments[0].MAC="02:00:00:00:00:AB"
				// Use a lower-case spelling that legacy accepts but the
				// canonical capability target builder normalizes.
				r.Projection.IPv6Targets[0].MAC="02:00:00:00:00:ab"
				r.Kernel.Assignments[0].MAC="02:00:00:00:00:ab"
			case "wrong_lan":r.LAN.Interface="br1"
			}
			if name=="loopback"||name=="noncanonical_target"||name=="wrong_lan" {
				fw,err:=firewall.Build(r.Projection,r.Projection,r.LAN,r.Kernel.Slot)
				if err!=nil { t.Fatal(err) }
				r.Kernel.Chains=fw.Final
				if err=r.Validate();err!=nil { t.Fatalf("expected legacy-valid fixture: %v",err) }
			}
			got,err:=LegacyCapabilityInput(r)
			if err==nil || !reflect.DeepEqual(got,routing.CapabilityInput{}) { t.Fatalf("accepted %+v / %v",got,err) }
		})
	}
}

func TestLegacyCapabilityBridgeStableVPNAndTiming(t *testing.T) {
	r:=legacyCapabilityFixture(t)
	r.Kernel.Assignments[0].Destination="wgc1"
	r.Projection.IPv4ExpectedEgress["192.0.2.10"]="wgc1"
	r.Projection.IPv4Overrides=nil
	target:=&r.Projection.IPv6Targets[0]
	target.Destination,target.Egress,target.Priority,target.Mark="wgc1","wgc1",12101,0x10000
	ledger,err:=kernelrules.Build(r.Projection,kernelrules.Ledger{})
	if err!=nil { t.Fatal(err) }
	r.Kernel.Ledger=ledger
	fw,err:=firewall.Build(r.Projection,r.Projection,r.LAN,r.Kernel.Slot)
	if err!=nil { t.Fatal(err) }
	r.Kernel.Chains=fw.Final
	in,err:=LegacyCapabilityInput(r)
	if err!=nil || in.WAN4!="" || in.WAN6!="" || len(in.Devices)!=1 || in.Devices[0].Destination!="wgc1" { t.Fatalf("%+v / %v",in,err) }
	raw,err:=EncodeLegacyCapabilityTransition(r,in,110,120)
	if err!=nil { t.Fatal(err) }
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil || e.Preview.Action!="no_policy_change" { t.Fatalf("%+v / %v",e,err) }
	for _,times:=range [][2]int64{{90,120},{95,99},{110,109}} {
		if _,err=EncodeLegacyCapabilityTransition(r,in,times[0],times[1]);err==nil { t.Fatal("invalid time accepted") }
	}
}
