package runtime

import (
	"fmt"
	"maps"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// LegacyCapabilityInput reconstructs a desired-policy preview from an
// existing validated schema-1 committed record. It preserves the recorded
// base and both families, never guesses missing preference metadata, and
// does not turn the record into a live observation or migration authority.
func LegacyCapabilityInput(r Record) (routing.CapabilityInput,error) {
	var zero routing.CapabilityInput
	if err:=r.Validate();err!=nil { return zero,err }
	if r.Idle || r.Kernel.Slot=="" || len(r.Kernel.Assignments)==0 ||
		r.ProfileFingerprint=="" || len(r.Preferred)!=len(r.Kernel.Assignments) {
		return zero,fmt.Errorf("active committed state with explicit preference metadata required")
	}
	var in routing.CapabilityInput
	for _,a:=range r.Kernel.Assignments {
		in.Devices=append(in.Devices,routing.CapabilityRequest{Assignment:a,Base:r.Preferred[a.IP],IPv6:routing.IPv6Forward})
		if a.Destination=="wan" {
			v4:=r.Projection.IPv4ExpectedEgress[a.IP]
			if in.WAN4!=""&&in.WAN4!=v4 { return zero,fmt.Errorf("inconsistent recorded WAN IPv4 egress") }
			in.WAN4=v4
		}
	}
	for _,t:=range r.Projection.IPv6Targets {
		if t.Destination=="wan" {
			if in.WAN6!=""&&in.WAN6!=t.Egress { return zero,fmt.Errorf("inconsistent recorded WAN IPv6 egress") }
			in.WAN6=t.Egress
		}
	}
	p,err:=routing.ProjectCapabilities(in)
	if err!=nil { return zero,err }
	c,err:=p.Components()
	if err!=nil { return zero,err }
	if !maps.Equal(c.IPv4Overrides,r.Projection.IPv4Overrides) ||
		!maps.Equal(c.IPv4ExpectedEgress,r.Projection.IPv4ExpectedEgress) ||
		!reflect.DeepEqual(c.RoutedIPv6,r.Projection.IPv6Targets) || len(c.ContainedIPv6)!=0 {
		return zero,fmt.Errorf("legacy projection differs from canonical capability policy")
	}
	fw,err:=firewall.PreviewCapabilityFirewall(p,p,r.LAN)
	if err!=nil { return zero,err }
	if len(r.Kernel.Chains)!=3 ||
		!reflect.DeepEqual(fw.FinalIPv4,r.Kernel.Chains[0].Rules) ||
		!reflect.DeepEqual(fw.FinalIPv6,r.Kernel.Chains[1].Rules) ||
		!reflect.DeepEqual(fw.IPv6Mark,r.Kernel.Chains[2].Rules) {
		return zero,fmt.Errorf("legacy firewall differs from canonical capability policy")
	}
	// Normalize the input order and identities using the canonical rows.
	in.Devices=nil
	for _,v:=range c.Managed {
		in.Devices=append(in.Devices,routing.CapabilityRequest{Assignment:v.Assignment,Base:v.Base,IPv6:v.IPv6})
	}
	return in,nil
}

// EncodeLegacyCapabilityTransition binds an offline transition to the exact
// actual prior record digest. No files are read/written and the returned bytes
// are NOT a journal. The caller still needs current boot, live discovery,
// sample, ownership, admission and guarded transaction evidence.
func EncodeLegacyCapabilityTransition(r Record, after routing.CapabilityInput, sample,prepared int64) ([]byte,error) {
	before,err:=LegacyCapabilityInput(r)
	if err!=nil { return nil,err }
	if prepared<r.CommittedUnix { return nil,fmt.Errorf("preparation predates committed record") }
	digest,err:=Digest(r)
	if err!=nil { return nil,err }
	return EncodeCapabilityTransition(CapabilityTransitionRequest{
		Binding:CapabilityBinding{BootID:r.BootID,IntentFingerprint:r.IntentFingerprint,
			ProfileFingerprint:r.ProfileFingerprint,BeforeDigest:digest,LastSampleUnix:r.LastSampleUnix,
			SampleUnix:sample,PreparedUnix:prepared},
		Before:before,After:after,LAN:r.LAN,Prior:r.Kernel.Ledger,
	})
}
