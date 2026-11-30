package runtime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// CapabilityPreviewSchema identifies an experimental envelope, not a new
// committed runtime schema. The legacy Store must reject this envelope.
const CapabilityPreviewSchema = 2
const capabilityPreviewKind = "capability_transition_preview"

// CapabilityBinding carries the expected identity of a future transaction.
// Syntax validation is not proof of live boot/intent/committed state or
// measurement freshness. A future executor must independently recheck all
// fields under the shared lock before staging and again before release.
type CapabilityBinding struct {
	BootID string
	IntentFingerprint string
	ProfileFingerprint string
	BeforeDigest string
	LastSampleUnix int64
	SampleUnix int64
	PreparedUnix int64
}

type CapabilityTransitionRequest struct {
	Binding CapabilityBinding
	Before routing.CapabilityInput
	After routing.CapabilityInput
	LAN firewall.LAN
	Prior kernelrules.Ledger
	// Optional during offline compatibility. The integrated planner supplies
	// complete evaluated state; old preview fixtures omit it.
	Decisions map[string]decision.AdaptiveState `json:"decisions,omitempty"`
}

// CapabilityTransitionPreview is not a native request or a journal. Rule
// bodies have no chain names, and ledger previews do not establish ownership.
type CapabilityTransitionPreview struct {
	Action string
	Before routing.CapabilityComponents
	After routing.CapabilityComponents
	BeforeLedger kernelrules.CapabilityLedgerPreview
	AfterLedger kernelrules.CapabilityLedgerPreview
	BeforeFirewall firewall.CapabilityFirewallPreview
	TransitionFirewall firewall.CapabilityFirewallPreview
}

func BuildCapabilityTransition(req CapabilityTransitionRequest) (CapabilityTransitionPreview,error) {
	var zero CapabilityTransitionPreview
	id:=req.Binding
	if !bootPattern.MatchString(id.BootID) || !digestPattern.MatchString(id.IntentFingerprint) ||
		!digestPattern.MatchString(id.ProfileFingerprint) || !digestPattern.MatchString(id.BeforeDigest) ||
		id.LastSampleUnix<0 || id.SampleUnix<=id.LastSampleUnix || id.PreparedUnix<id.SampleUnix {
		return zero,fmt.Errorf("invalid capability transition binding")
	}
	before,err:=routing.ProjectCapabilities(req.Before)
	if err!=nil { return zero,err }
	after,err:=routing.ProjectCapabilities(req.After)
	if err!=nil { return zero,err }
	old,err:=before.Components()
	if err!=nil { return zero,err }
	next,err:=after.Components()
	if err!=nil { return zero,err }
	if len(old.Managed)==0 { return zero,fmt.Errorf("empty inventory requires lifecycle handling") }
	if req.Decisions!=nil {
		if err=validateCapabilityDecisions(req.Decisions,next.Managed,id.PreparedUnix);err!=nil{return zero,err}
	}
	prior,err:=kernelrules.PreviewCapabilityLedger(before,req.Prior)
	if err!=nil { return zero,err }
	// Require the entire prior ledger, including canonical rule order.
	// Never silently adopt an extra rule or allocate a missing prior rule.
	if !sameRules(prior.IPv4,req.Prior.IPv4) || !sameRules(prior.IPv6,req.Prior.IPv6) {
		return zero,fmt.Errorf("prior capability ledger mismatch")
	}
	desired,err:=kernelrules.PreviewCapabilityLedger(after,req.Prior)
	if err!=nil { return zero,err }
	oldFW,err:=firewall.PreviewCapabilityFirewall(before,before,req.LAN)
	if err!=nil { return zero,err }
	fw,err:=firewall.PreviewCapabilityFirewall(before,after,req.LAN)
	if err!=nil { return zero,err }
	changes,err:=routing.DiffCapabilities(req.Before,req.After)
	if err!=nil { return zero,err }
	if len(changes)!=len(fw.AffectedMACs) {
		return zero,fmt.Errorf("capability and firewall affected scope mismatch")
	}
	affected:=map[string]bool{}
	for _,mac:=range fw.AffectedMACs { affected[mac]=true }
	for _,change:=range changes {
		if !affected[change.Before.MAC] { return zero,fmt.Errorf("missing affected MAC") }
	}
	action:="guarded_change"
	if len(changes)==0 {
		if !reflect.DeepEqual(old,next) || !reflect.DeepEqual(prior,desired) ||
			!reflect.DeepEqual(oldFW,fw) {
			return zero,fmt.Errorf("no-op changed canonical policy")
		}
		action="no_policy_change"
	}
	return CapabilityTransitionPreview{Action:action,Before:old,After:next,BeforeLedger:prior,
		AfterLedger:desired,BeforeFirewall:oldFW,TransitionFirewall:fw},nil
}

// CapabilityTransitionEnvelope supports offline serialization/reconstruction
// tests only. It is deliberately incompatible with the current runtime and
// control stores. It is not a second live journal and grants no authority.
type CapabilityTransitionEnvelope struct {
	Schema int `json:"schema"`
	Kind string `json:"kind"`
	Request CapabilityTransitionRequest `json:"request"`
	Preview CapabilityTransitionPreview `json:"preview"`
}

func (e CapabilityTransitionEnvelope) Validate() error {
	if e.Schema!=CapabilityPreviewSchema || e.Kind!=capabilityPreviewKind {
		return fmt.Errorf("unsupported capability preview schema")
	}
	want,err:=BuildCapabilityTransition(e.Request)
	if err!=nil { return err }
	if !reflect.DeepEqual(want,e.Preview) {
		return fmt.Errorf("capability preview differs from canonical reconstruction")
	}
	return nil
}

// EncodeCapabilityTransition returns a bounded canonical JSON representation.
// This format is not written to the router by any current code.
func EncodeCapabilityTransition(req CapabilityTransitionRequest) ([]byte,error) {
	p,err:=BuildCapabilityTransition(req)
	if err!=nil { return nil,err }
	e:=CapabilityTransitionEnvelope{Schema:CapabilityPreviewSchema,Kind:capabilityPreviewKind,Request:req,Preview:p}
	raw,err:=json.Marshal(e)
	if err!=nil { return nil,err }
	if len(raw)>maxBytes { return nil,fmt.Errorf("capability preview exceeds limit") }
	return raw,nil
}

// DecodeCapabilityTransition accepts only exact canonical bytes produced by
// the encoder. This also rejects duplicate keys, unknown fields, alternate
// spellings, trailing content and ambiguous representations. Integrity is
// not authentication: a fully regenerated envelope is still just a preview.
func DecodeCapabilityTransition(raw []byte) (CapabilityTransitionEnvelope,error) {
	var e CapabilityTransitionEnvelope
	if len(raw)==0 || len(raw)>maxBytes { return e,fmt.Errorf("invalid capability preview length") }
	if err:=json.Unmarshal(raw,&e);err!=nil { return CapabilityTransitionEnvelope{},err }
	if err:=e.Validate();err!=nil { return CapabilityTransitionEnvelope{},err }
	canonical,err:=json.Marshal(e)
	if err!=nil { return CapabilityTransitionEnvelope{},err }
	if !bytes.Equal(raw,canonical) { return CapabilityTransitionEnvelope{},fmt.Errorf("noncanonical capability preview") }
	return e,nil
}
