package runtime

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func stateOnlyCapabilityFixture(t *testing.T)(CapabilityRecord,CapabilityTransitionRequest){
	t.Helper()
	_,r,_:=proposedCapabilityFixture(t)
	d,e:=CapabilityRecordDigest(r);if e!=nil{t.Fatal(e)}
	states:=map[string]decision.AdaptiveState{}
	for ip,v:=range r.Decisions{v.WANGoodVPNRuns=1;states[ip]=v}
	return r,CapabilityTransitionRequest{Binding:CapabilityBinding{
		BootID:r.BootID,IntentFingerprint:r.IntentFingerprint,ProfileFingerprint:r.ProfileFingerprint,
		BeforeDigest:d,LastSampleUnix:r.LastSampleUnix,SampleUnix:130,PreparedUnix:140},
		Before:r.Input,After:r.Input,LAN:r.LAN,Prior:r.Ledger,Decisions:states}
}

func TestCapabilityStateOnlyKeepsExactActivePolicy(t *testing.T){
	r,req:=stateOnlyCapabilityFixture(t)
	raw,e:=EncodeCapabilityTransition(req);if e!=nil{t.Fatal(e)}
	next,e:=PrepareCapabilityStateOnly(r,raw);if e!=nil{t.Fatal(e)}
	if next.Slot!=r.Slot||!reflect.DeepEqual(next.Input,r.Input)||!reflect.DeepEqual(next.Ledger,r.Ledger)||!reflect.DeepEqual(next.Chains,r.Chains)||next.LastSampleUnix!=130||next.CommittedUnix!=140{t.Fatal(next)}
	ip:=r.Input.Devices[0].IP
	if next.Decisions[ip].WANGoodVPNRuns!=1||r.Decisions[ip].WANGoodVPNRuns!=0{t.Fatal("decision state lost or prior changed")}
	b,e:=EncodeCapabilityRecord(next);if e!=nil{t.Fatal(e)}
	if _,e=DecodeCapabilityRecord(b);e!=nil{t.Fatal(e)}
	if _,e=PrepareCapabilityStateOnly(next,raw);e==nil{t.Fatal("replay admitted")}
}

func TestCapabilityStateOnlyRefusesMismatchedEnvelope(t *testing.T){
	for _,name:=range []string{"digest","boot","intent","profile","watermark","missing_decisions","switch_clock","policy_change","noncanonical"}{
		t.Run(name,func(t *testing.T){
			r,req:=stateOnlyCapabilityFixture(t)
			ip:=r.Input.Devices[0].IP
			switch name{
			case "digest":req.Binding.BeforeDigest=req.Binding.IntentFingerprint
			case "boot":req.Binding.BootID="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "intent":req.Binding.IntentFingerprint=req.Binding.BeforeDigest
			case "profile":req.Binding.ProfileFingerprint=req.Binding.BeforeDigest
			case "watermark":req.Binding.LastSampleUnix--
			case "missing_decisions":req.Decisions=nil
			case "switch_clock":v:=req.Decisions[ip];v.LastSwitchUnix=130;req.Decisions[ip]=v
			case "policy_change":
				req.After.Devices=append(req.After.Devices[:0:0],req.After.Devices...)
				req.After.Devices[0].Destination="wgc1";req.After.Devices[0].IPv6="forward";req.After.WAN4=""
			}
			raw,e:=EncodeCapabilityTransition(req);if e!=nil{t.Fatal(e)}
			if name=="noncanonical"{raw=append(raw,'\n')}
			if next,e:=PrepareCapabilityStateOnly(r,raw);e==nil||next.Schema!=0{t.Fatal(name,next,e)}
		})
	}
}
