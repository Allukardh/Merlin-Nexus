package routing

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func TestCapabilitySelectionMixedIsolationAndRecovery(t *testing.T){
	p,_:=config.Adaptive("balanced")
	wan:=capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wan",IPv6Forward)
	vpn:=capabilityDevice("192.0.2.11","02:00:00:00:00:11","wgc2","wgc2",IPv6Forward)
	before:=CapabilityInput{Devices:[]CapabilityRequest{wan,vpn},WAN4:"ppp0",WAN6:"ppp0"}
	states:=map[string]decision.AdaptiveState{wan.IP:{},vpn.IP:{}}
	rank:=[]decision.Path{{Name:"wan",Health:decision.Up,Score:20},{Name:"wgc2",Health:decision.Up,Score:100}}
	degraded:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,IPv6:decision.Down}
	got,e:=SelectCapabilities(p,1000,before,states,rank,degraded,decision.WANDualCandidate,"ppp0","")
	if e!=nil||len(got.Changes)!=1||got.Changes[0].After.IP!=wan.IP||got.Changes[0].After.IPv6!=IPv6Contain||got.Desired.Devices[1]!=vpn||got.Desired.WAN6!=""{t.Fatal(got,e)}
	contained:=got.Desired
	rank[0].Health=decision.Unknown
	hold:=decision.WANAssessment{Candidate:decision.WANNoCandidate,IPv4:decision.Up}
	got,e=SelectCapabilities(p,1010,contained,states,rank,hold,decision.WANIPv4Candidate,"ppp0","ppp1")
	if e!=nil||len(got.Changes)!=0||!reflect.DeepEqual(got.Desired,contained){t.Fatal(got,e)}
	rank[0].Health=decision.Up
	dual:=decision.WANAssessment{Candidate:decision.WANDualCandidate,IPv4:decision.Up,IPv6:decision.Up,ClientIPv6:decision.Up}
	got,e=SelectCapabilities(p,1020,contained,states,rank,dual,decision.WANNoCandidate,"ppp0","ppp0")
	if e!=nil||len(got.Changes)!=1||got.Changes[0].After.IPv6!=IPv6Forward||got.Desired.Devices[1]!=vpn{t.Fatal(got,e)}
}

func TestCapabilitySelectionDegradedFallbackAndCrossModeCounters(t *testing.T){
	p,_:=config.Adaptive("balanced")
	d:=capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wgc1",IPv6Forward)
	before:=CapabilityInput{Devices:[]CapabilityRequest{d}}
	s:=decision.AdaptiveState{}
	s.WANBadVPNRuns=p.Policy.WANStableRuns-1
	s.LastSwitchUnix=1
	states:=map[string]decision.AdaptiveState{d.IP:s}
	rank:=[]decision.Path{{Name:"wan",Health:decision.Up,Score:10},{Name:"wgc1",Health:decision.Up,Score:100}}
	a:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,IPv6:decision.Down}
	got,e:=SelectCapabilities(p,10000,before,states,rank,a,decision.WANDualCandidate,"ppp0","")
	if e!=nil||len(got.Changes)!=0||got.Decisions[d.IP].State.WANBadVPNRuns!=0{t.Fatal(got,e)}
	rank[1].Health=decision.Down
	got,e=SelectCapabilities(p,10000,before,states,rank,a,decision.WANIPv4Candidate,"ppp0","")
	if e!=nil||len(got.Changes)!=1||got.Desired.Devices[0].Destination!="wan"||got.Desired.Devices[0].IPv6!=IPv6Contain{t.Fatal(got,e)}
	rank[1].Health=decision.Up
	dual:=decision.WANAssessment{Candidate:decision.WANDualCandidate,IPv4:decision.Up,IPv6:decision.Up,ClientIPv6:decision.Up}
	got,e=SelectCapabilities(p,10000,before,states,rank,dual,decision.WANIPv4Candidate,"ppp0","ppp0")
	if e!=nil||len(got.Changes)!=0||got.Decisions[d.IP].State.WANBadVPNRuns!=1||states[d.IP].WANBadVPNRuns!=s.WANBadVPNRuns{t.Fatal(got,e)}
}
func TestCapabilitySelectionRejectsInconsistentInput(t *testing.T){
	p,_:=config.Adaptive("balanced")
	d:=capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wgc1",IPv6Forward)
	before:=CapabilityInput{Devices:[]CapabilityRequest{d}}
	for _,name:=range []string{"missing_state","duplicate_rank","missing_wan","unverified_up","unverified_down","invalid_mode","missing_egress","bad_previous"}{
		t.Run(name,func(t *testing.T){
			states:=map[string]decision.AdaptiveState{d.IP:{}}
			rank:=[]decision.Path{{Name:"wan",Health:decision.Up,Score:10},{Name:"wgc1",Health:decision.Down}}
			a:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,IPv6:decision.Down}
			prev:=decision.WANIPv4Candidate;w4:="ppp0"
			switch name{
			case "missing_state":delete(states,d.IP)
			case "duplicate_rank":rank=append(rank,rank[0])
			case "missing_wan":rank=rank[1:]
			case "unverified_up":a.Candidate=decision.WANNoCandidate
			case "unverified_down":a.Candidate=decision.WANNoCandidate;rank[0].Health=decision.Down
			case "invalid_mode":a.Candidate="bad"
			case "missing_egress":w4=""
			case "bad_previous":prev="bad"
			}
			got,e:=SelectCapabilities(p,10000,before,states,rank,a,prev,w4,"")
			if e==nil||len(got.Desired.Devices)!=0{t.Fatal(got,e)}
		})
	}
}
