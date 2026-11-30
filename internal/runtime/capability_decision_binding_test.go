package runtime

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func TestCapabilityCommitBindsEvaluatedState(t *testing.T){
	old,prior,_:=proposedCapabilityFixture(t)
	in,e:=LegacyCapabilityInput(old);if e!=nil{t.Fatal(e)}
	ip:=in.Devices[0].IP
	d:=prior.Decisions[ip]
	d.QuarantineUntil=map[string]int64{"wgc4":300}
	d.PendingVPN,d.PendingRuns="wgc2",3
	next,raw,e:=PrepareCapabilityCommit(prior,in,130,140,map[string]decision.AdaptiveState{ip:d})
	if e!=nil{t.Fatal(e)}
	env,e:=DecodeCapabilityTransition(raw)
	if e!=nil||!reflect.DeepEqual(env.Request.Decisions[ip],d){t.Fatal(env,e)}
	got:=next.Decisions[ip]
	if got.PendingRuns!=0||got.LastSwitchUnix!=d.LastSwitchUnix||got.QuarantineUntil["wgc4"]!=300||prior.Decisions[ip].QuarantineUntil["wgc4"]!=0{t.Fatal(got,prior.Decisions[ip])}
	in.Devices[0].Destination="wgc1";in.WAN4,in.WAN6="",""
	d.LastSwitchUnix=140
	next,_,e=PrepareCapabilityCommit(prior,in,130,140,map[string]decision.AdaptiveState{ip:d})
	if e!=nil||next.Decisions[ip].LastSwitchUnix!=140{t.Fatal(next,e)}
}
func TestCapabilityCommitRejectsInvalidEvaluatedState(t *testing.T){
	for _,name:=range []string{"missing","extra","negative","future","false_switch","missed_switch"}{
		t.Run(name,func(t *testing.T){
			old,prior,_:=proposedCapabilityFixture(t)
			in,e:=LegacyCapabilityInput(old);if e!=nil{t.Fatal(e)}
			ip:=in.Devices[0].IP
			d:=prior.Decisions[ip]
			states:=map[string]decision.AdaptiveState{ip:d}
			switch name{
			case "missing":delete(states,ip)
			case "extra":states["192.0.2.99"]=d
			case "negative":d.WANBadVPNRuns=-1;states[ip]=d
			case "future":d.LastSwitchUnix=141;states[ip]=d
			case "false_switch":d.LastSwitchUnix=140;states[ip]=d
			case "missed_switch":in.Devices[0].Destination="wgc1";in.WAN4,in.WAN6="","";in.Devices[0].IPv6=routing.IPv6Forward
			}
			if _,raw,e:=PrepareCapabilityCommit(prior,in,130,140,states);e==nil||raw!=nil{t.Fatal("invalid state accepted",name,e)}
		})
	}
}
