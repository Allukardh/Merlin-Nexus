package cycle

import (
 "encoding/hex"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
)

// A bounded, privacy-conscious presentation of advisory evidence only.
// No native identifiers, commands, paths, route targets or free-form
// diagnostic messages are copied into these summaries.
type ManualPartialOption struct {
 Selection ManualPartialSelection `json:"selection"`
 Operation ManualPartialOperation `json:"operation"`
 Consequence string `json:"consequence"`
}
type ManualPartialAvailability struct {
 Status string `json:"status"`
 Phase string `json:"phase,omitempty"`
 Mode RetirementMode `json:"mode,omitempty"`
 CommittedSide string `json:"committed_side,omitempty"`
 Options []ManualPartialOption `json:"options"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func manualOption(s ManualPartialSelection)ManualPartialOption{
 v:=ManualPartialOption{Selection:s,Operation:manualPartialOperation(s)}
 switch s{
 case SelectManualPartialInitial,SelectManualPartialForward:v.Consequence="return_removed_devices_to_native_forwarding"
 case SelectManualPartialReverseStart,SelectManualPartialReverseResume:v.Consequence="restore_prior_nexus_policy_without_reverting_native_selection"
 }
 return v
}
func manualPendingShape(d *PartialLifecycleDiagnostic)bool{
 if d==nil||!d.StructuralComplete||d.ApplyEnabled||d.Stage.ApplyEnabled{return false}
 if d.Mode!=RetirementRestorable&&d.Mode!=RetirementForwardOnly{return false}
 switch d.Phase{
 case "partial_prepare","partial_guard","partial_swap","partial_rules","partial_verify":
  if d.CommittedSide!="before"{return false}
 case "partial_persist":
  if d.CommittedSide!="before"&&d.CommittedSide!="after"{return false}
 case "partial_release","partial_cleanup":
  if d.CommittedSide!="after"{return false}
 case "partial_reverse_rules","partial_reverse_swap","partial_reverse_verify","partial_reverse_release","partial_reverse_cleanup","partial_reverse_final","partial_reverse_done":
  return d.Mode==RetirementRestorable&&d.CommittedSide=="before"&&reflect.DeepEqual(d.Inspections,[]string{"inspect_reverse_resume"})
 default:return false
 }
 want:=[]string{"inspect_forward"}
 if d.Mode==RetirementRestorable&&(d.Phase=="partial_rules"||d.Phase=="partial_verify"){want=append(want,"inspect_reverse_start")}
 return reflect.DeepEqual(d.Inspections,want)
}

// DescribeManualPartialAvailability offers inspections, not an execution
// recommendation. No default and no fallback; an invalid shape has no
// options even if a caller inserted an apparently eligible string.
func DescribeManualPartialAvailability(i LifecycleInspection)ManualPartialAvailability{
 out:=ManualPartialAvailability{Status:"not_available",Options:[]ManualPartialOption{}}
 if partialEntryAllowed(i){
  out.Status="initial_inspection_required"
  out.Options=append(out.Options,manualOption(SelectManualPartialInitial))
  return out
 }
 if i.PendingPhase!=""{out.Status="pending_inspection_blocked"}
 if !manualPendingShape(i.Partial){return out}
 for _,s:=range []ManualPartialSelection{SelectManualPartialForward,SelectManualPartialReverseStart,SelectManualPartialReverseResume}{
  if partialChoiceAllowed(i,PartialInspectionChoice(s)){out.Options=append(out.Options,manualOption(s))}
 }
 if len(out.Options)==0{return out}
 out.Status="pending_inspection_required"
 out.Phase=i.Partial.Phase;out.Mode=i.Partial.Mode;out.CommittedSide=i.Partial.CommittedSide
 return out
}

type ManualPartialReview struct {
 EvidenceSchema int `json:"evidence_schema"`
 Fingerprint string `json:"fingerprint"`
 CanonicalBytes int `json:"canonical_bytes"`
 Option ManualPartialOption `json:"option"`
 Phase string `json:"phase"`
 Mode RetirementMode `json:"mode"`
 CommittedSide string `json:"committed_side"`
 ProofBoundary string `json:"proof_boundary"`
 RetainedDevicesProved int `json:"retained_devices_proved"`
 RemovedDevicesProved int `json:"removed_devices_proved"`
 FullScopeRouteProof bool `json:"full_scope_route_proof"`
 RecordedEvidenceOnly bool `json:"recorded_evidence_only"`
 FreshProofRequired bool `json:"fresh_proof_required"`
 NativeSelectionReverted bool `json:"native_selection_reverted"`
 WorkerEventsAcknowledged bool `json:"worker_events_acknowledged"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func manualReviewRetained(r routeverify.Result)bool{
 if !r.Complete||r.ApplyEnabled||len(r.Devices)==0{return false}
 for _,d:=range r.Devices{
  if !d.Complete||!d.IPv4.Verified||len(d.IPv6)==0{return false}
  for _,v:=range d.IPv6{if !v.Verified{return false}}
 }
 return true
}
func manualReviewCombined(r routeverify.PartialRemovalResult)bool{
 if !r.Complete||r.ApplyEnabled||!r.Removed.Complete||r.Removed.ApplyEnabled||len(r.Removed.Devices)==0||!manualReviewRetained(r.Retained){return false}
 for _,d:=range r.Removed.Devices{
  if !d.Complete||!d.IPv4.Verified||len(d.PriorMarkedIPv6)+len(d.NativeIPv6)==0{return false}
  for _,group:=range [][]routeverify.Evidence{d.PriorMarkedIPv6,d.NativeIPv6}{for _,v:=range group{if !v.Verified{return false}}}
 }
 return true
}
func manualReviewFingerprint(s string)bool{
 b,e:=hex.DecodeString(s)
 return e==nil&&len(b)==32&&hex.EncodeToString(b)==s
}

// ReviewManualPartialEvidence parses a saved document offline. It does
// not read the router, authenticate the document, or establish freshness.
// Counts are only the recorded proved devices at this specific boundary;
// zero removed proofs at retained_only is not zero affected devices.
func ReviewManualPartialEvidence(raw []byte,fingerprint string)(out ManualPartialReview,err error){
 v,e:=DecodeManualPartialEvidence(raw,fingerprint);if e!=nil{return out,fmt.Errorf("manual evidence cannot be reviewed: %w",e)}
 return reviewManualPartialEvidence(v)
}

// The caller has already decoded canonical evidence into an owned value.
// Do not decode caller-controlled bytes again after confirmation.
func reviewManualPartialEvidence(v ManualPartialEvidence)(out ManualPartialReview,err error){
 defer func(){if err!=nil{out=ManualPartialReview{}}}()
 if !manualReviewFingerprint(v.ProfileFingerprint){return out,fmt.Errorf("invalid recorded profile fingerprint")}
 canonical,e:=EncodeManualPartialEvidence(v);if e!=nil{return out,e}
 out.EvidenceSchema=v.Schema;out.Fingerprint=canonical.Fingerprint;out.CanonicalBytes=len(canonical.Evidence)
 out.Option=manualOption(v.Selection)
 out.RecordedEvidenceOnly=true;out.FreshProofRequired=true
 combined:=func(r routeverify.PartialRemovalResult)error{
  if !manualReviewCombined(r){return fmt.Errorf("incomplete recorded combined route proof")}
  out.RetainedDevicesProved=len(r.Retained.Devices);out.RemovedDevicesProved=len(r.Removed.Devices);out.FullScopeRouteProof=true
  return nil
 }
 retained:=func(r routeverify.Result)error{
  if !manualReviewRetained(r){return fmt.Errorf("incomplete recorded retained route proof")}
  out.RetainedDevicesProved=len(r.Devices)
  return nil
 }
 if v.Initial!=nil{
  i:=v.Initial;q:=i.Removal.Plan
  canonicalPlan,e:=DecodePartialRemoval(*i.Removal.Record);if e!=nil{return out,e}
  if !reflect.DeepEqual(canonicalPlan,*q)||q.ApplyEnabled||q.Before.ProfileFingerprint!=v.ProfileFingerprint||i.Removal.Record.Identity.BeforeDigest!=i.Lifecycle.CommittedDigest||q.After.IntentFingerprint!=i.Lifecycle.IntentFingerprint||q.Before.BootID!=i.Lifecycle.BootID{return out,fmt.Errorf("inconsistent recorded initial scope")}
  out.Phase="partial_prepare";out.Mode=q.Scope.Mode;out.CommittedSide="before";out.ProofBoundary="before"
  if e=combined(i.Removal.Routes);e!=nil{return out,e}
  if out.RetainedDevicesProved!=len(q.Scope.Retained)||out.RemovedDevicesProved!=len(q.Scope.Removed){return out,fmt.Errorf("inconsistent recorded device counts")}
  return out,nil
 }
 i:=v.Pending;d:=i.Lifecycle.Partial
 if !manualPendingShape(d)||!manualReviewFingerprint(d.JournalFingerprint){return out,fmt.Errorf("inconsistent recorded pending scope")}
 out.Phase=d.Phase;out.Mode=d.Mode;out.CommittedSide=d.CommittedSide
 if i.Forward!=nil{
  f:=i.Forward
  if !f.EvidenceComplete||f.ApplyEnabled||f.Stage.ApplyEnabled||f.Routes.ApplyEnabled||f.Phase!=d.Phase||f.Mode!=d.Mode||f.CommittedSide!=d.CommittedSide||f.JournalFingerprint!=d.JournalFingerprint||!reflect.DeepEqual(f.Stage,d.Stage){return out,fmt.Errorf("inconsistent recorded forward evidence")}
  want:="after";switch d.Phase{case "partial_prepare","partial_guard","partial_swap":want="before";case "partial_rules":want="retained_only"}
  if f.ProofBoundary!=want{return out,fmt.Errorf("inconsistent recorded forward boundary")}
  out.ProofBoundary=want
  if want=="retained_only"{
   if f.Routes.Complete||f.Routes.Removed.Complete||len(f.Routes.Removed.Devices)!=0{return out,fmt.Errorf("unexpected combined proof at mixed boundary")}
   return out,retained(f.Routes.Retained)
  }
  return out,combined(f.Routes)
 }
 r:=i.Reverse
 if !r.EvidenceComplete||r.ApplyEnabled||r.Stage.ApplyEnabled||r.Plan==nil||r.Plan.ApplyEnabled||r.JournalFingerprint!=d.JournalFingerprint||!reflect.DeepEqual(r.Stage,d.Stage)||r.Plan.PriorDigest!=i.Lifecycle.CommittedDigest||!manualReviewFingerprint(r.Plan.OriginFingerprint){return out,fmt.Errorf("inconsistent recorded reverse evidence")}
 want:="restored";if v.Selection==SelectManualPartialReverseStart||d.Phase=="partial_reverse_rules"||d.Phase=="partial_reverse_swap"{want="retained_only"}
 if r.ProofBoundary!=want{return out,fmt.Errorf("inconsistent recorded reverse boundary")}
 out.ProofBoundary=want
 if want=="retained_only"{
  if r.Restored.Complete||r.Restored.Removed.Complete||len(r.Restored.Removed.Devices)!=0{return out,fmt.Errorf("unexpected restored proof at mixed boundary")}
  return out,retained(r.Retained)
 }
 if !reflect.DeepEqual(r.Retained,r.Restored.Retained){return out,fmt.Errorf("inconsistent restored retained proof")}
 return out,combined(r.Restored)
}

// Confirmation describes a deliberate choice of an exact reviewed
// document. It is not authentication, a writer capability or permission.
type ManualPartialConfirmation struct {
 Operation ManualPartialOperation `json:"operation"`
 Fingerprint string `json:"fingerprint"`
 AcknowledgeFreshProofRequired bool `json:"acknowledge_fresh_proof_required"`
 AcknowledgeNativeSelectionUnchanged bool `json:"acknowledge_native_selection_unchanged"`
}
func ValidateManualPartialConfirmation(raw []byte,fingerprint string,c ManualPartialConfirmation)error{
 review,e:=ReviewManualPartialEvidence(raw,fingerprint);if e!=nil{return e}
 return validateManualPartialConfirmation(review,c)
}
func validateManualPartialConfirmation(review ManualPartialReview,c ManualPartialConfirmation)error{
 if c.Operation!=review.Option.Operation||c.Fingerprint!=review.Fingerprint||!c.AcknowledgeFreshProofRequired||!c.AcknowledgeNativeSelectionUnchanged{return fmt.Errorf("explicit matching operation and acknowledgements required")}
 return nil
}
