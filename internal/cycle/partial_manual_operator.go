package cycle

import "fmt"

// Options are derived from the recorded lifecycle embedded in a saved
// selected proof. Other options are structural inspection candidates,
// not alternate route proofs, recommendations or executable choices.
type ManualPartialOptionsReview struct {
 EvidenceSchema int `json:"evidence_schema"`
 Fingerprint string `json:"fingerprint"`
 Selected ManualPartialOption `json:"selected"`
 Availability ManualPartialAvailability `json:"availability"`
 SelectedProofBoundary string `json:"selected_proof_boundary"`
 OtherOptionsRequireInspection bool `json:"other_options_require_inspection"`
 RecordedEvidenceOnly bool `json:"recorded_evidence_only"`
 FreshProofRequired bool `json:"fresh_proof_required"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func ReviewManualPartialOptions(raw []byte,fingerprint string)(out ManualPartialOptionsReview,err error){
 v,e:=DecodeManualPartialEvidence(raw,fingerprint);if e!=nil{return out,e}
 review,e:=reviewManualPartialEvidence(v);if e!=nil{return out,e}
 var life *LifecycleInspection
 if v.Initial!=nil{life=v.Initial.Lifecycle}else{life=v.Pending.Lifecycle}
 if life==nil{return out,fmt.Errorf("recorded lifecycle unavailable")}
 availability:=DescribeManualPartialAvailability(*life)
 selected:=false
 for _,opt:=range availability.Options{if opt==review.Option{selected=true}}
 if !selected||availability.ApplyEnabled{return out,fmt.Errorf("selected proof absent from recorded availability")}
 return ManualPartialOptionsReview{EvidenceSchema:review.EvidenceSchema,Fingerprint:review.Fingerprint,Selected:review.Option,Availability:availability,SelectedProofBoundary:review.ProofBoundary,OtherOptionsRequireInspection:true,RecordedEvidenceOnly:true,FreshProofRequired:true},nil
}

// This is an offline preparation document only. Its confirmation field
// records supplied explicit acknowledgements, never grants permission.
// A future internal caller must still present the full exact evidence
// and confirmation to the existing lock-bound executor.
type ManualPartialPreparedConfirmation struct {
 EvidenceSchema int `json:"evidence_schema"`
 Confirmation ManualPartialConfirmation `json:"confirmation"`
 Selected ManualPartialOption `json:"selected"`
 ProofBoundary string `json:"proof_boundary"`
 FullScopeRouteProof bool `json:"full_scope_route_proof"`
 RecordedEvidenceOnly bool `json:"recorded_evidence_only"`
 FreshProofRequired bool `json:"fresh_proof_required"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func PrepareManualPartialConfirmation(raw []byte,fingerprint string,confirmation ManualPartialConfirmation)(out ManualPartialPreparedConfirmation,err error){
 review,e:=ReviewManualPartialEvidence(raw,fingerprint);if e!=nil{return out,e}
 if e=validateManualPartialConfirmation(review,confirmation);e!=nil{return out,e}
 return ManualPartialPreparedConfirmation{EvidenceSchema:review.EvidenceSchema,Confirmation:confirmation,Selected:review.Option,ProofBoundary:review.ProofBoundary,FullScopeRouteProof:review.FullScopeRouteProof,RecordedEvidenceOnly:true,FreshProofRequired:true},nil
}
