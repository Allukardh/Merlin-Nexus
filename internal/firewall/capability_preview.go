package firewall

import (
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// CapabilityFirewallPreview contains rule bodies only, no chain names or
// attachment instructions. It cannot be supplied to the existing driver.
// A guarded transaction and exact live ownership proof remain mandatory.
type CapabilityFirewallPreview struct {
	FinalIPv4 [][]string
	FinalIPv6 [][]string
	IPv6Mark [][]string
	GuardIPv4 [][]string
	GuardIPv6 [][]string
	AffectedMACs []string
}

func capabilityPolicies(p routing.CapabilityProjection) (map[string]policy,error) {
	c,err:=p.Components()
	if err!=nil { return nil,err }
	out:=map[string]policy{}
	for _,row:=range c.Managed {
		out[row.MAC]=policy{IP:row.IP,MAC:row.MAC,V4:row.IPv4Egress,V6:row.IPv6Egress,
			Destination:row.Destination,Override:row.IPv4Override,Contain6:row.IPv6==routing.IPv6Contain}
	}
	for _,t:=range c.RoutedIPv6 {
		v,ok:=out[t.MAC]
		if !ok || v.Contain6 || v.IP!=t.IPv4 || v.V6!=t.Egress || v.Destination!=t.Destination {
			return nil,fmt.Errorf("inconsistent routed capability")
		}
		v.Mark=t.Mark
		out[t.MAC]=v
	}
	for _,v:=range out {
		if v.Contain6 && (v.Mark!=0 || v.V6!="") || !v.Contain6 && v.Mark==0 {
			return nil,fmt.Errorf("invalid IPv6 policy coverage")
		}
	}
	return out,nil
}

// PreviewCapabilityFirewall composes the same rule semantics as legacy Build
// for forwarded devices and explicit all-external IPv6 containment for the
// degraded device. Only stable inventory is supported; no native apply.
func PreviewCapabilityFirewall(before,after routing.CapabilityProjection,lan LAN) (CapabilityFirewallPreview,error) {
	var out CapabilityFirewallPreview
	l6,err:=containmentPrefixes(lan)
	if err!=nil { return out,err }
	l4,err:=prefixes(lan.Local4,true)
	if err!=nil { return out,err }
	old,err:=capabilityPolicies(before)
	if err!=nil { return out,err }
	next,err:=capabilityPolicies(after)
	if err!=nil { return out,err }
	// Base identity remains part of the stable-inventory contract, even
	// when an effective route/override would otherwise look identical.
	a,_:=before.Components()
	b,_:=after.Components()
	if len(a.Managed)!=len(b.Managed) { return out,fmt.Errorf("membership change requires intent reconciliation") }
	for i,v:=range a.Managed {
		w:=b.Managed[i]
		if v.IP!=w.IP || v.MAC!=w.MAC || v.Base!=w.Base {
			return out,fmt.Errorf("identity or base change requires intent reconciliation")
		}
	}
	p,err:=buildPolicyPlan(old,next,lan,l4,l6,"A")
	if err!=nil { return out,err }
	return CapabilityFirewallPreview{FinalIPv4:p.Final[0].Rules,FinalIPv6:p.Final[1].Rules,
		IPv6Mark:p.Final[2].Rules,GuardIPv4:p.Temporary[0].Rules,GuardIPv6:p.Temporary[1].Rules,
		AffectedMACs:p.AffectedMACs},nil
}

// BuildInitialCapability prepares detached specifications for a first
// policy with no prior owned chains. It never claims actual absence,
// attaches chains, or relaxes the stable-inventory transition contract.
func BuildInitialCapability(p routing.CapabilityProjection, lan LAN) (Plan, error) {
 var zero Plan
 l6, err := containmentPrefixes(lan)
 if err != nil { return zero, err }
 l4, err := prefixes(lan.Local4, true)
 if err != nil { return zero, err }
 next, err := capabilityPolicies(p)
 if err != nil { return zero, err }
 if len(next) == 0 { return zero, fmt.Errorf("initial selected policy required") }
 return buildPolicyPlan(nil, next, lan, l4, l6, "A")
}
