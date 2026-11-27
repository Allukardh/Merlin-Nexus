package control

import (
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// PartialReverseStep describes a canonical operation, not permission to
// execute it. Every step must be independently observed before and after
// a future receipt-bound mutation. Proof steps perform no mutation.
type PartialReverseStep struct {
 Kind string `json:"kind"`
 Name string `json:"name"`
}

func (s PartialReverseStep) receiptName() string { return s.Kind + "/" + s.Name }

type PartialReversePlan struct {
 OriginFingerprint string `json:"origin_fingerprint"`
 PriorDigest string `json:"prior_digest"`
 Steps []PartialReverseStep `json:"steps"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// PlanPartialReverse is a pure contract. Only the fully swapped, guarded
// rules/verify boundaries are eligible, and only while the immutable prior
// record is still committed. The caller must separately prove the native
// scope, exact journal and live chain/rule shape under the control lock.
// The forward evidence remains immutable; no reverse journal or writer
// is enabled by this function.
func PlanPartialReverse(origin Record, committedDigest string) (out PartialReversePlan, err error) {
 if e:=origin.Validate();e!=nil{return out,e}
 if origin.PartialRemoval==nil||origin.PartialRemoval.Mode!=RetirementRestorable {
  return out,fmt.Errorf("restorable partial removal required")
 }
 if origin.Phase!="partial_rules"&&origin.Phase!="partial_verify" {
  return out,fmt.Errorf("partial reverse origin phase not eligible")
 }
 if committedDigest==""||committedDigest!=origin.Identity.BeforeDigest {
  return out,fmt.Errorf("partial reverse requires exact prior committed state")
 }
 x,e:=RecordFingerprint(origin);if e!=nil{return out,e}
 del,e:=origin.PartialRemovalDeletes();if e!=nil{return out,e}
 out.OriginFingerprint=x
 out.PriorDigest=committedDigest
 add:=func(kind,name string){out.Steps=append(out.Steps,PartialReverseStep{Kind:kind,Name:name})}
 // Restore every deletable rule in canonical order, including rules that
 // may still be present at the origin. An exact present rule is a no-op,
 // never an addition or adoption. Retained rules are not in this list.
 for _,v:=range append(append([]kernelrules.Rule{},del.IPv4...),del.IPv6...){
  add("restore_rule",partialRuleName(v))
 }
 // Keep the desired chain attached until the corresponding prior chain
 // has been reattached. Both filters are DROP/RETURN only; temporary
 // guards remain attached throughout the swap. Prior first is mandatory.
 for i,c:=range origin.Firewall.Before {
  add("attach_prior",c.Name)
  add("detach_desired",origin.Firewall.After.Final[i].Name)
 }
 add("prove_restored","prior_and_retained")
 for _,c:=range origin.Firewall.After.Temporary{add("release_guard",c.Name)}
 for _,c:=range origin.Firewall.After.Final{add("remove_desired",c.Name)}
 for _,c:=range origin.Firewall.After.Temporary{add("remove_guard",c.Name)}
 add("prove_final","prior_and_retained")
 return out,nil
}

// ValidatePartialReverseReceipts checks an ordered prefix against the
// immutable originating record. A started receipt may only be the last
// entry. Neither a complete prefix nor this validator proves live policy;
// the future stage observer must corroborate each receipt and the
// committed digest before permitting any mutation or journal clear.
func ValidatePartialReverseReceipts(origin Record, committedDigest string, plan PartialReversePlan, receipts []StageEvidence) error {
 want,e:=PlanPartialReverse(origin,committedDigest);if e!=nil{return e}
 if !reflect.DeepEqual(want,plan){return fmt.Errorf("partial reverse contract differs from origin")}
 if len(receipts)>len(want.Steps){return fmt.Errorf("excess partial reverse receipts")}
 for i,r:=range receipts{
  if r.Name!=want.Steps[i].receiptName()||(r.Status!="complete"&&r.Status!="started")||
   r.Status=="started"&&i!=len(receipts)-1 {
   return fmt.Errorf("invalid ordered partial reverse receipt")
  }
 }
 return nil
}
