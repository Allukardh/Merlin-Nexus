package cycle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/health"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/preflight"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// capabilityCycleHistory is volatile and usable only for the exact prior
// committed record/sample/scope. A restart or mismatch discards streaks.
type capabilityCycleHistory struct{
	recordDigest,scope string
	sample int64
	mode decision.WANCandidate
	recovery decision.WANRecoveryState
}

type capabilityCyclePlan struct{
	Assessment decision.WANAssessment
	Ranking []decision.Path
	Selection routing.CapabilitySelection
	Envelope []byte
	StateOnlyAfter []byte
	// GuardedJournal is a pristine documentary proposal, not admission.
	// Mutually exclusive with StateOnlyAfter; nil for unchanged policy.
	GuardedJournal *control.CapabilityJournal
	scope string
	// Proposed, not committed. Do not advance history or counters on
	// preparation alone. Persistence must bind the actual successor.
	Recovery decision.WANRecoveryState
}

type capabilityCyclePrior struct{
	digest,boot,intent,profile,fingerprint string
	committed,sample int64
	input routing.CapabilityInput
	lan firewall.LAN
	ledger kernelrules.Ledger
	states map[string]decision.AdaptiveState
}

func decodeCapabilityCyclePrior(raw []byte)(capabilityCyclePrior,error){
	var zero capabilityCyclePrior
	canonical,e:=canonicalCapabilityCommittedBytes(raw);if e!=nil{return zero,e}
	raw=canonical
	var header struct{Schema int}
	if e:=json.Unmarshal(raw,&header);e!=nil{return zero,e}
	switch header.Schema{
	case runtime.Schema:
		var r runtime.Record
		if e:=json.Unmarshal(raw,&r);e!=nil{return zero,e}
		b,e:=json.Marshal(r);if e!=nil||!bytes.Equal(b,raw){return zero,fmt.Errorf("noncanonical prior record")}
		in,e:=runtime.LegacyCapabilityInput(r);if e!=nil{return zero,e}
		d,e:=runtime.Digest(r);if e!=nil{return zero,e}
		return capabilityCyclePrior{d,r.BootID,r.IntentFingerprint,r.Profile,r.ProfileFingerprint,r.CommittedUnix,r.LastSampleUnix,in,r.LAN,r.Kernel.Ledger,r.Decisions},nil
	case runtime.CapabilityRecordSchema:
		r,e:=runtime.DecodeCapabilityRecord(raw);if e!=nil{return zero,e}
		d,e:=runtime.CapabilityRecordDigest(r);if e!=nil{return zero,e}
		return capabilityCyclePrior{d,r.BootID,r.IntentFingerprint,r.Profile,r.ProfileFingerprint,r.CommittedUnix,r.LastSampleUnix,r.Input,r.LAN,r.Ledger,r.Decisions},nil
	default:return zero,fmt.Errorf("unknown committed schema")
	}
}

// prepareCapabilityCycleWindow composes existing pure decision and policy
// builders with the exact committed record and measured scope. No writer,
// active probe, ownership claim or execution authority. Its canonical
// envelope and reconstructed successor remain proposals, not durable state.
func prepareCapabilityCycleWindow(p config.AdaptiveProfile,policy decision.WANRecoveryPolicy,raw []byte,before,after wanFamilyScope,s health.Sample,proof *wanIndependentWindow,now int64,history capabilityCycleHistory)(capabilityCyclePlan,error){
	var zero capabilityCyclePlan
	prior,e:=decodeCapabilityCyclePrior(raw);if e!=nil{return zero,e}
	fp,e:=p.Fingerprint();if e!=nil{return zero,e}
	if prior.boot!=after.boot||prior.profile!=p.Name||prior.fingerprint!=fp||prior.intent!=after.snapshot.IntentFingerprint||
		now<prior.committed||s.Result.StartedAt<prior.committed{return zero,fmt.Errorf("committed identity or sample boundary changed")}
	if after.snapshot.Inventory.IntentStatus!=inventory.IntentSelected{return zero,fmt.Errorf("managed intent unavailable")}
	rows,e:=routing.PreviewCapabilities(prior.input);if e!=nil{return zero,e}
	hosts:=map[string]inventory.Host{}
	for _,v:=range after.snapshot.Inventory.Hosts{
		if _,ok:=hosts[v.IPv4];ok{return zero,fmt.Errorf("duplicate native identity")}
		hosts[v.IPv4]=v
	}
	if len(hosts)!=len(rows){return zero,fmt.Errorf("managed inventory changed")}
	for _,r:=range rows{
		h,ok:=hosts[r.IP];m,e:=normalizedMAC(h.MAC)
		if !ok||e!=nil||m!=r.MAC||h.Interface!=r.Base{return zero,fmt.Errorf("managed identity or base changed")}
		if e=exactNativeBase(after.snapshot.Rules4,r.IP,r.Base);e!=nil{return zero,e}
	}
	lan:=firewall.LAN{Interface:"br0"}
	lan.Local4,e=preflight.ConnectedPrefixes(after.snapshot.WAN4.Raw,"br0",true);if e!=nil{return zero,e}
	lan.Local6,e=preflight.ConnectedPrefixes(after.snapshot.WAN6.Raw,"br0",false);if e!=nil{return zero,e}
	if !reflect.DeepEqual(lan,prior.lan){return zero,fmt.Errorf("committed LAN changed")}
	if e=prior.ledger.Verify(after.snapshot.Rules4,after.snapshot.Rules6);e!=nil{return zero,e}
	if history.recordDigest!=prior.digest||history.sample!=prior.sample||history.scope!=after.digest{
		history=capabilityCycleHistory{}
	}
	_,assessment,recovery,e:=assessWANFamilyWindow(p,policy,before,after,s,proof,now,prior.sample,history.recovery)
	if e!=nil{return zero,e}
	ranking,e:=health.FreshCapabilityRanking(p,s,after.snapshot,now,prior.sample,policy.MaxAgeSec,assessment)
	if e!=nil{return zero,e}
	selection,e:=routing.SelectCapabilities(p,now,prior.input,prior.states,ranking,assessment,history.mode,after.snapshot.WAN4.Interface,after.snapshot.WAN6.Interface)
	if e!=nil{return zero,e}
	evaluated:=make(map[string]decision.AdaptiveState,len(selection.Decisions))
	for ip,v:=range selection.Decisions{evaluated[ip]=v.State}
	envelope,e:=runtime.EncodeCapabilityTransition(runtime.CapabilityTransitionRequest{
		Binding:runtime.CapabilityBinding{BootID:prior.boot,IntentFingerprint:prior.intent,ProfileFingerprint:prior.fingerprint,BeforeDigest:prior.digest,LastSampleUnix:prior.sample,SampleUnix:s.Result.FinishedAt,PreparedUnix:now},
		Before:prior.input,After:selection.Desired,LAN:prior.lan,Prior:prior.ledger,Decisions:evaluated,
	})
	if e!=nil{return zero,e}
	out:=capabilityCyclePlan{Assessment:assessment,Ranking:ranking,Selection:selection,Envelope:envelope,Recovery:recovery,scope:after.digest}
	// Do not implicitly migrate an unchanged legacy record. Its existing
	// state-only lifecycle remains separate until explicit migration.
	if len(selection.Changes)!=0{
		canonical,e:=canonicalCapabilityCommittedBytes(raw);if e!=nil{return zero,e}
		j,e:=PrepareCapabilityJournal(canonical,envelope);if e!=nil{return zero,e}
		out.GuardedJournal=&j
	}else{
		var header struct{Schema int}
		if e=json.Unmarshal(raw,&header);e!=nil{return zero,e}
		if header.Schema==runtime.CapabilityRecordSchema{
			r,e:=runtime.DecodeCapabilityRecord(raw);if e!=nil{return zero,e}
			next,e:=runtime.PrepareCapabilityStateOnly(r,envelope);if e!=nil{return zero,e}
			out.StateOnlyAfter,e=runtime.EncodeCapabilityRecord(next);if e!=nil{return zero,e}
		}
	}
	return out,nil
}
