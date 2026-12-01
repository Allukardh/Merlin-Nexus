package cycle

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// PrepareCapabilityJournal reconstructs the exact successor and transition
// from canonical prior committed bytes and the reviewed envelope. No lock,
// live evidence or native authority is implied; no bytes are written.
func PrepareCapabilityJournal(before, envelope []byte) (control.CapabilityJournal,error) {
	var zero control.CapabilityJournal
	e,err:=runtime.DecodeCapabilityTransition(envelope)
	if err!=nil { return zero,err }
	var header struct{Schema int `json:"schema"`}
	if err=json.Unmarshal(before,&header);err!=nil { return zero,err }
	id:=e.Request.Binding
	var next runtime.CapabilityRecord
	var canonical []byte
	var oldChains []firewall.Chain
	switch header.Schema {
	case runtime.Schema:
		var old runtime.Record
		if err=json.Unmarshal(before,&old);err!=nil { return zero,err }
		want,err:=json.Marshal(old)
		if err!=nil||!bytes.Equal(want,before) { return zero,fmt.Errorf("noncanonical legacy record") }
		next,canonical,err=runtime.PrepareCapabilityCommitFromLegacy(old,e.Request.After,id.SampleUnix,id.PreparedUnix,e.Request.Decisions)
		if err!=nil { return zero,err }
		oldChains=old.Kernel.Chains
	case runtime.CapabilityRecordSchema:
		old,err:=runtime.DecodeCapabilityRecord(before)
		if err!=nil { return zero,err }
		next,canonical,err=runtime.PrepareCapabilityCommit(old,e.Request.After,id.SampleUnix,id.PreparedUnix,e.Request.Decisions)
		if err!=nil { return zero,err }
		oldChains=old.Chains
	default:
		return zero,fmt.Errorf("unsupported prior committed schema")
	}
	if !bytes.Equal(canonical,envelope) { return zero,fmt.Errorf("transition not bound to exact prior") }
	after,err:=runtime.EncodeCapabilityRecord(next)
	if err!=nil { return zero,err }
	afterDigest,err:=runtime.CapabilityRecordDigest(next)
	if err!=nil { return zero,err }
	fw:=e.Preview.TransitionFirewall
	r:=control.CapabilityJournal{Schema:control.CapabilityJournalSchema,Kind:"capability_transaction",
		Phase:"capability_prepare",UpdatedUnix:id.PreparedUnix,
		Identity:control.RecoveryIdentity{BootID:id.BootID,BeforeDigest:id.BeforeDigest,AfterDigest:afterDigest},
		Before:append([]byte(nil),before...),After:after,Envelope:append([]byte(nil),envelope...),
		EnvelopeDigest:fmt.Sprintf("%x",sha256.Sum256(envelope)),
		BeforeLedger:e.Request.Prior,AfterLedger:next.Ledger,
		Firewall:control.FirewallRecord{Before:oldChains,After:firewall.Plan{Slot:next.Slot,
			Final:next.Chains,Temporary:[]firewall.Chain{
				{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4TX",Rules:fw.GuardIPv4},
				{Binary:"ip6tables",Table:"filter",Parent:"FORWARD",Name:"NX6TX",Rules:fw.GuardIPv6},
			},AffectedMACs:fw.AffectedMACs}}}
	if err=r.Validate();err!=nil { return zero,err }
	return r,nil
}

// ValidateCapabilityJournal independently regenerates the immutable payload.
// Receipt validation is structural, not proof of actual attachment, stage
// ownership or safe release. No existing controller consumes this journal.
func ValidateCapabilityJournal(r control.CapabilityJournal) error {
	if r.Identity.BeforeAbsent { return fmt.Errorf("initial capability preparation requires dedicated lifecycle") }
	if err:=r.Validate();err!=nil { return err }
	want,err:=PrepareCapabilityJournal(r.Before,r.Envelope)
	if err!=nil { return err }
	if r.UpdatedUnix<want.UpdatedUnix { return fmt.Errorf("journal predates preparation") }
	want.UpdatedUnix=r.UpdatedUnix
	want.Phase=r.Phase
	want.Stages=r.Stages
	want.Guards=r.Guards
	want.Releases=r.Releases
	want.Cleanup=r.Cleanup
	if !reflect.DeepEqual(want,r) { return fmt.Errorf("capability journal differs from canonical reconstruction") }
	return nil
}

// PrepareInitialCapabilityJournal reconstructs the first canonical record
// and full initial firewall plan without inventing prior committed bytes
// or an ordinary stable-transition envelope. No filesystem or kernel access.
func PrepareInitialCapabilityJournal(after runtime.CapabilityRecord) (control.CapabilityJournal, error) {
 var zero control.CapabilityJournal
 raw, err := runtime.EncodeCapabilityRecord(after)
 if err != nil { return zero, err }
 want, plan, err := runtime.PrepareInitialCapabilityRecord(after.BootID, after.IntentFingerprint,
  after.Profile, after.ProfileFingerprint, after.Input, after.LAN, after.LastSampleUnix, after.CommittedUnix)
 if err != nil { return zero, err }
 expected, err := runtime.EncodeCapabilityRecord(want)
 if err != nil || !bytes.Equal(raw, expected) { return zero, fmt.Errorf("not a canonical initial record") }
 digest, err := runtime.CapabilityRecordDigest(want)
 if err != nil { return zero, err }
 j := control.CapabilityJournal{
  Schema: control.CapabilityJournalSchema, Kind: "capability_initial_transaction",
  Phase: "capability_initial_prepare", UpdatedUnix: want.CommittedUnix,
  Identity: control.RecoveryIdentity{BootID: want.BootID, BeforeAbsent: true, AfterDigest: digest},
  Before: json.RawMessage("null"), After: expected, Envelope: json.RawMessage("null"),
  AfterLedger: want.Ledger, Firewall: control.FirewallRecord{After: plan},
 }
 if err := j.Validate(); err != nil { return zero, err }
 return j, nil
}

// canonicalCapabilityPreparation is intentionally shared only by creation
// and the initial documentary startup hold. Ordinary phase/recovery/kernel
// adapters continue to reject initial journals.
func canonicalCapabilityPreparation(j control.CapabilityJournal) (control.CapabilityJournal, error) {
 var zero control.CapabilityJournal
 if err := j.Validate(); err != nil { return zero, err }
 if !j.Identity.BeforeAbsent { return PrepareCapabilityJournal(j.Before, j.Envelope) }
 after, err := runtime.DecodeCapabilityRecord(j.After)
 if err != nil { return zero, err }
 return PrepareInitialCapabilityJournal(after)
}
