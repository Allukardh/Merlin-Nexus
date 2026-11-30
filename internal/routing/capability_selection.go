package routing

import (
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

// CapabilitySelection is a pure candidate, never an apply or persistence
// receipt. The caller must bind ranking, assessment and previous comparison
// mode to the same trusted measurement history and committed inventory.
type CapabilitySelection struct {
	Desired CapabilityInput
	Decisions map[string]decision.AdaptiveResult
	ComparisonMode decision.WANCandidate
	Changes []CapabilityChange
}

// SelectCapabilities reuses EvaluateAdaptive for one effective destination
// per device. IPv6 policy is explicit, not a second destination decision.
// A degraded WAN is an outage fallback, not an elective performance
// downgrade of a healthy dual-stack VPN. This conservative policy requires
// later calibration; a contained WAN can still return to a healthy VPN
// through the existing stability/tolerance rules.
func SelectCapabilities(p config.AdaptiveProfile,now int64,before CapabilityInput,states map[string]decision.AdaptiveState,ranking []decision.Path,assessment decision.WANAssessment,previousMode decision.WANCandidate,wan4,wan6 string)(CapabilitySelection,error){
	var zero CapabilitySelection
	if e:=p.Validate();e!=nil{return zero,e}
	if now<=0{return zero,fmt.Errorf("invalid selection clock")}
	rows,e:=PreviewCapabilities(before);if e!=nil{return zero,e}
	if len(rows)==0||len(states)!=len(rows){return zero,fmt.Errorf("incomplete prior device state")}
	byName:=map[string]decision.Path{}
	for _,v:=range ranking{
		if !validPath(v.Name)||!validMetric(v.Score)||(v.Health!=decision.Up&&v.Health!=decision.Down&&v.Health!=decision.Unknown){return zero,fmt.Errorf("invalid ranked path")}
		if _,ok:=byName[v.Name];ok{return zero,fmt.Errorf("duplicate ranked path")}
		byName[v.Name]=v
	}
	wan,ok:=byName["wan"];if !ok{return zero,fmt.Errorf("WAN ranking required")}
	mode:=assessment.Candidate
	switch mode{
	case decision.WANIPv4Candidate:
		if assessment.IPv4!=decision.Up||(assessment.IPv6!=decision.Down&&assessment.ClientIPv6!=decision.Down){return zero,fmt.Errorf("inconsistent degraded candidate")}
	case decision.WANDualCandidate:
		if assessment.IPv4!=decision.Up||assessment.IPv6!=decision.Up||assessment.ClientIPv6!=decision.Up{return zero,fmt.Errorf("inconsistent dual candidate")}
	case decision.WANNoCandidate:
		if wan.Health==decision.Up{return zero,fmt.Errorf("unverified WAN ranked up")}
	default:return zero,fmt.Errorf("invalid capability candidate")
	}
	if wan.Health==decision.Down&&(mode!=decision.WANNoCandidate||assessment.IPv4!=decision.Down){return zero,fmt.Errorf("unverified WAN outage")}
	if wan.Health!=decision.Up{mode=decision.WANNoCandidate}
	switch previousMode{case "",decision.WANNoCandidate,decision.WANIPv4Candidate,decision.WANDualCandidate:default:return zero,fmt.Errorf("invalid previous comparison mode")}
	out:=CapabilitySelection{ComparisonMode:mode,Decisions:map[string]decision.AdaptiveResult{}}
	for _,row:=range rows{
		s,ok:=states[row.IP];if !ok{return zero,fmt.Errorf("missing prior device state")}
		if mode!=previousMode||mode==decision.WANNoCandidate{
			s.WANBadVPNRuns,s.WANGoodVPNRuns=0,0
		}
		paths:=ranking
		if mode==decision.WANIPv4Candidate&&row.Destination!="wan"&&byName[row.Destination].Health==decision.Up{
			paths=append([]decision.Path(nil),ranking...)
			for i:=range paths{if paths[i].Name=="wan"{paths[i].Health=decision.Unknown;paths[i].Score=0}}
		}
		result:=decision.EvaluateAdaptive(p,now,row.Destination,row.Base,paths,s)
		v:=CapabilityRequest{Assignment:row.Assignment,Base:row.Base,IPv6:row.IPv6}
		v.Destination=result.Destination
		if v.Destination=="wan"{
			if result.Verified&&mode!=decision.WANNoCandidate{
				v.IPv6=IPv6Forward
				if mode==decision.WANIPv4Candidate{v.IPv6=IPv6Contain}
				out.Desired.WAN4=wan4
				if v.IPv6==IPv6Forward{out.Desired.WAN6=wan6}
			}else{
				// Inconclusive evidence preserves the exact current WAN
				// policy and egress; it cannot admit a new WAN device.
				if row.Destination!="wan"{return zero,fmt.Errorf("unverified WAN selection")}
				out.Desired.WAN4=before.WAN4
				if v.IPv6==IPv6Forward{out.Desired.WAN6=before.WAN6}
			}
		}else{
			v.IPv6=IPv6Forward
		}
		out.Desired.Devices=append(out.Desired.Devices,v)
		out.Decisions[row.IP]=result
	}
	out.Changes,e=DiffCapabilities(before,out.Desired);if e!=nil{return zero,e}
	if _,e=ProjectCapabilities(out.Desired);e!=nil{return zero,e}
	return out,nil
}
