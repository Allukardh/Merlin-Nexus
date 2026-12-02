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

// validateInitialCapabilityStages reconstructs the immutable initial
// preparation. Receipts establish historical documentary order only;
// they cannot authorize adoption or prove an actual kernel effect.
func validateInitialCapabilityStages(j control.CapabilityJournal) error {
 if !j.Identity.BeforeAbsent { return fmt.Errorf("initial capability journal required") }
 want,err:=canonicalCapabilityPreparation(j)
 if err!=nil{return err}
 if j.UpdatedUnix<want.UpdatedUnix || j.Phase=="capability_initial_prepare"&&len(j.Stages)==0&&j.UpdatedUnix!=want.UpdatedUnix {
  return fmt.Errorf("invalid initial preparation timestamp")
 }
 want.UpdatedUnix=j.UpdatedUnix
 want.Stages=j.Stages
 want.Phase=j.Phase
 want.Guards=j.Guards
 want.Cleanup=j.Cleanup
 want.Releases=j.Releases
 want.NativeReturnIntent=j.NativeReturnIntent
 want.InitialRules=j.InitialRules
 want.InitialAttachments=j.InitialAttachments
 want.InitialRollback=j.InitialRollback
 if j.InitialRollback!=nil{
  record,err:=runtime.DecodeCapabilityRecord(j.After);if err!=nil{return err}
  if j.InitialRollback.SourceUnix<record.CommittedUnix{return fmt.Errorf("initial rollback source predates preparation")}
 }
 if j.NativeReturnIntent!=""{
  record,err:=runtime.DecodeCapabilityRecord(j.After);if err!=nil{return err}
  if j.NativeReturnIntent==record.IntentFingerprint{return fmt.Errorf("native return requires changed intent")}
 }
 if !reflect.DeepEqual(want,j){return fmt.Errorf("initial journal differs from canonical reconstruction")}
 return nil
}

// advanceInitialCapabilityStage shares the ordered receipt grammar
// but accepts only detached stage steps. No ordinary transition, guard,
// cleanup, persistence or execution authority follows from this function.
func advanceInitialCapabilityStage(current control.CapabilityJournal, observed string, step CapabilityJournalStep, now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix{return zero,fmt.Errorf("stale initial journal or timestamp")}
 if current.Phase!="capability_initial_prepare"||step.Kind!="stage"||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("only initial detached stage receipts supported")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 var names []string
 for _,c:=range next.Firewall.After.Final{names=append(names,c.Name)}
 for _,c:=range next.Firewall.After.Temporary{names=append(names,c.Name)}
 if err=advanceCapabilityReceipt(&next.Stages,names,[]string{"created_complete","created_partial","uncertain"},step);err!=nil{return zero,err}
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// advanceInitialGuardPreparation shares ordered receipts but is restricted
// to entering initial_guard and recording one guard effect. No ordinary
// phase, attachment of final policy, release or persistence is admitted.
func advanceInitialGuardPreparation(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix{return zero,fmt.Errorf("stale initial guard journal or timestamp")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 switch step.Kind{
 case "phase":
  if current.Phase!="capability_initial_prepare"||step.Phase!="capability_initial_guard"||step.Name!=""||step.Status!=""{return zero,fmt.Errorf("invalid initial guard phase edge")}
  next.Phase=step.Phase
 case "guard":
  if current.Phase!="capability_initial_guard"||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial guard receipt")}
  names:=[]string{next.Firewall.After.Temporary[0].Name,next.Firewall.After.Temporary[1].Name}
  if err=advanceCapabilityReceipt(&next.Guards,names,[]string{"attached"},step);err!=nil{return zero,err}
 default:return zero,fmt.Errorf("unsupported initial guard step")
 }
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// advanceInitialCancellation permits only abandonment before any guard
// receipt. Previously confirmed ownership is required even for a detached
// object. There is no authority to release protection or adopt creation.
func advanceInitialCancellation(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix{return zero,fmt.Errorf("stale initial cancellation")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 switch step.Kind{
 case "phase":
  if (current.Phase!="capability_initial_prepare"&&current.Phase!="capability_initial_guard")||len(current.Guards)!=0||step.Phase!="capability_initial_cancel"||step.Name!=""||step.Status!=""{return zero,fmt.Errorf("detached cancellation requires no guard receipts")}
  next.Phase=step.Phase
 case "cleanup":
  if current.Phase!="capability_initial_cancel"||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial cancellation receipt")}
  var names []string
  for _,v:=range current.Stages{names=append(names,v.Name)}
  if err=advanceCapabilityReceipt(&next.Cleanup,names,[]string{"deleted"},step);err!=nil{return zero,err}
 default:return zero,fmt.Errorf("unsupported initial cancellation step")
 }
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// advanceInitialNativeReturn records the explicit return intent and ordered
// release effects. It does not itself establish native safety.
func advanceInitialNativeReturn(current control.CapabilityJournal,observed,zeroIntent string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix||zeroIntent==""{return zero,fmt.Errorf("stale initial native return")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 switch step.Kind{
 case "phase":
  if step.Name!=""||step.Status!=""{return zero,fmt.Errorf("invalid initial return phase edge")}
  switch{
  case (current.Phase=="capability_initial_guard"||current.Phase=="capability_initial_rollback")&&step.Phase=="capability_initial_return":
   next.NativeReturnIntent=zeroIntent
  case current.Phase=="capability_initial_return"&&step.Phase=="capability_initial_return_cleanup"&&current.NativeReturnIntent==zeroIntent:
  default:return zero,fmt.Errorf("invalid initial return phase edge")
  }
  next.Phase=step.Phase
 case "release":
  if current.Phase!="capability_initial_return"||current.NativeReturnIntent!=zeroIntent||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial return receipt")}
  var names []string
  for _,v:=range current.Guards{names=append(names,v.Name)}
  if err=advanceCapabilityReceipt(&next.Releases,names,[]string{"detached"},step);err!=nil{return zero,err}
 case "cleanup":
  if current.Phase!="capability_initial_return_cleanup"||current.NativeReturnIntent!=zeroIntent||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial return cleanup")}
  var names []string
  for _,v:=range current.Stages{names=append(names,v.Name)}
  if err=advanceCapabilityReceipt(&next.Cleanup,names,[]string{"deleted"},step);err!=nil{return zero,err}
 default:return zero,fmt.Errorf("unsupported initial return step")
 }
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// Initial ledger application begins with actual absent prior. Only exact
// ordered IPv6 rules derived by the initial builder may be installed.
func advanceInitialRulePreparation(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix{return zero,fmt.Errorf("stale initial rule journal")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 switch step.Kind{
 case "phase":
  if current.Phase!="capability_initial_guard"||step.Phase!="capability_initial_rules"||step.Name!=""||step.Status!=""{return zero,fmt.Errorf("invalid initial rule phase")}
  next.Phase=step.Phase
 case "rule":
  if current.Phase!="capability_initial_rules"||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial rule receipt")}
  var names []string
  for _,v:=range current.AfterLedger.IPv6{names=append(names,fmt.Sprint(v.Priority))}
  if err=advanceCapabilityReceipt(&next.InitialRules,names,[]string{"installed"},step);err!=nil{return zero,err}
 default:return zero,fmt.Errorf("unsupported initial rule operation")
 }
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// Extend the initial journal, not the ordinary before/after transaction.
// Only the exact final chains may be connected after the full ledger.
func advanceInitialAttachment(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if err:=validateInitialCapabilityStages(current);err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix{return zero,fmt.Errorf("stale initial attachment journal")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 switch step.Kind{
 case "phase":
  if current.Phase!="capability_initial_rules"||step.Phase!="capability_initial_attach"||step.Name!=""||step.Status!=""{return zero,fmt.Errorf("invalid initial attachment phase")}
  next.Phase=step.Phase
 case "attach":
  if current.Phase!="capability_initial_attach"||step.Phase!=""||step.Name==""{return zero,fmt.Errorf("invalid initial attachment receipt")}
  var names []string
  for _,v:=range current.Firewall.After.Final{names=append(names,v.Name)}
  if err=advanceCapabilityReceipt(&next.InitialAttachments,names,[]string{"attached"},step);err!=nil{return zero,err}
 default:return zero,fmt.Errorf("unsupported initial attachment operation")
 }
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}
