package cycle

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "io"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

// Manual partial operations are an offline internal contract, not a
// firmware/CLI authorization surface. There is no worker/mailbox adapter.
const ManualPartialSchema = 1
const MaxManualPartialEvidenceBytes = 8 << 20

type ManualPartialSelection string
const (
 SelectManualPartialInitial ManualPartialSelection = "inspect_initial"
 SelectManualPartialForward ManualPartialSelection = "inspect_forward"
 SelectManualPartialReverseStart ManualPartialSelection = "inspect_reverse_start"
 SelectManualPartialReverseResume ManualPartialSelection = "inspect_reverse_resume"
)
type ManualPartialOperation string
const (
 ManualPartialForwardStart ManualPartialOperation = "start_partial_forward"
 ManualPartialForwardResume ManualPartialOperation = "resume_partial_forward"
 ManualPartialReverseStart ManualPartialOperation = "start_partial_reverse"
 ManualPartialReverseResume ManualPartialOperation = "resume_partial_reverse"
)

type ManualPartialEvidence struct {
 Schema int `json:"schema"`
 Selection ManualPartialSelection `json:"selection"`
 ProfileFingerprint string `json:"profile_fingerprint"`
 Target4 string `json:"target4"`
 Target6 string `json:"target6"`
 Initial *PartialEntryInspection `json:"initial,omitempty"`
 Pending *PartialSpecialistInspection `json:"pending,omitempty"`
 ApplyEnabled bool `json:"apply_enabled"`
}
type ManualPartialObservation struct {
 Evidence json.RawMessage `json:"evidence"`
 Fingerprint string `json:"fingerprint"`
}
type ManualPartialResult struct {
 Operation ManualPartialOperation `json:"operation"`
 Forward *control.ForwardResult `json:"forward,omitempty"`
 Reverse *control.PartialReverseResult `json:"reverse,omitempty"`
 Complete bool `json:"complete"`
}

func manualPartialOperation(s ManualPartialSelection)ManualPartialOperation{
 switch s{
 case SelectManualPartialInitial:return ManualPartialForwardStart
 case SelectManualPartialForward:return ManualPartialForwardResume
 case SelectManualPartialReverseStart:return ManualPartialReverseStart
 case SelectManualPartialReverseResume:return ManualPartialReverseResume
 default:return ""
 }
}
func(v ManualPartialEvidence)validate()error{
 op:=manualPartialOperation(v.Selection)
 if v.Schema!=ManualPartialSchema||op==""||v.ProfileFingerprint==""||v.Target4==""||v.Target6==""||v.ApplyEnabled{return fmt.Errorf("invalid manual partial evidence header")}
 if v.Selection==SelectManualPartialInitial{
  i:=v.Initial
  if v.Pending!=nil||i==nil||i.Lifecycle==nil||!partialEntryAllowed(*i.Lifecycle)||!i.EvidenceComplete||i.ApplyEnabled||i.Removal==nil||i.Removal.Plan==nil||i.Removal.Record==nil||i.Removal.ApplyEnabled||!i.Removal.Routes.Complete||i.Removal.Routes.ApplyEnabled{return fmt.Errorf("complete initial partial evidence required")}
  // The journal payload contains RawMessage fields. Validate against a
  // rebuilt canonical record as well, so nested duplicate/unknown fields
  // in an opaque payload cannot survive ordinary typed re-encoding.
  q,e:=DecodePartialRemoval(*i.Removal.Record);if e!=nil{return e}
  want,e:=PartialRemovalRecord(q);if e!=nil{return e}
  a,e:=json.Marshal(want);if e!=nil{return e}
  b,e:=json.Marshal(i.Removal.Record);if e!=nil{return e}
  if !bytes.Equal(a,b){return fmt.Errorf("noncanonical initial manual partial record")}
  return nil
 }
 if v.Initial!=nil||v.Pending==nil||v.Pending.Choice!=PartialInspectionChoice(v.Selection)||!partialExecutionAllowed(*v.Pending,PartialExecutionChoice(op)){return fmt.Errorf("complete selected pending evidence required")}
 return nil
}

// Canonical compact JSON is the wire representation. Fingerprint detects
// accidental selection mismatch, not authenticity or permission. Fresh
// exact evidence is still mandatory under the existing writer lock.
func EncodeManualPartialEvidence(v ManualPartialEvidence)(ManualPartialObservation,error){
 var out ManualPartialObservation
 if e:=v.validate();e!=nil{return out,e}
 raw,e:=json.Marshal(v);if e!=nil{return out,e}
 if len(raw)>MaxManualPartialEvidenceBytes{return out,fmt.Errorf("manual partial evidence exceeds limit")}
 out.Evidence=raw;out.Fingerprint=fmt.Sprintf("%x",sha256.Sum256(raw))
 return out,nil
}

// Decode accepts canonical field order and values, with insignificant
// JSON whitespace permitted. Exact re-encoding rejects duplicate keys,
// alternate spellings and unknown fields, not just malformed JSON.
func DecodeManualPartialEvidence(raw []byte,fingerprint string)(out ManualPartialEvidence,err error){
 if len(raw)==0||len(raw)>MaxManualPartialEvidenceBytes||fingerprint==""{return out,fmt.Errorf("bounded manual partial evidence and fingerprint required")}
 defer func(){if err!=nil{out=ManualPartialEvidence{}}}()
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if e:=d.Decode(&out);e!=nil{return out,e}
 var extra any;if e:=d.Decode(&extra);e!=io.EOF{return out,fmt.Errorf("trailing manual partial evidence")}
 canonical,e:=EncodeManualPartialEvidence(out);if e!=nil{return out,e}
 var compact bytes.Buffer
 if e=json.Compact(&compact,raw);e!=nil{return out,e}
 if !bytes.Equal(compact.Bytes(),canonical.Evidence)||fingerprint!=canonical.Fingerprint{return out,fmt.Errorf("noncanonical or mismatched manual partial evidence")}
 // RawMessage payloads retain input whitespace on decode. Re-decode
 // canonical bytes so the writer's exact typed comparison does not
 // confuse harmless formatting with a changed advisory record.
 out=ManualPartialEvidence{}
 if e=json.Unmarshal(canonical.Evidence,&out);e!=nil{return out,e}
 return out,nil
}

// InspectManualPartial explicitly selects one advisory proof. No choice
// means refusal; a failed proof never produces a usable observation.
func(g IntentGate)InspectManualPartial(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection,selection ManualPartialSelection)(ManualPartialObservation,error){
 var zero ManualPartialObservation
 if manualPartialOperation(selection)==""{return zero,fmt.Errorf("explicit manual partial inspection selection required")}
 if e:=g.partialAdapters(c);e!=nil{return zero,e}
 fp,e:=p.Fingerprint();if e!=nil{return zero,e}
 v:=ManualPartialEvidence{Schema:ManualPartialSchema,Selection:selection,ProfileFingerprint:fp,Target4:g.Target4,Target6:g.Target6}
 if selection==SelectManualPartialInitial{
  i,e:=g.InspectPartialEntry(ctx,c,p,expected);if e!=nil{return zero,e};v.Initial=&i
 }else{
  i,e:=g.InspectPartialSpecialist(ctx,c,p,expected,PartialInspectionChoice(selection));if e!=nil{return zero,e};v.Pending=&i
 }
 if e=ctx.Err();e!=nil{return zero,e}
 return EncodeManualPartialEvidence(v)
}

// ExecuteManualPartial requires an explicit confirmation of the exact
// reviewed evidence. Decode into private typed evidence, review and
// bind confirmation before touching any adapter. The chosen specialist
// independently repeats the proof under its writer lock. No fallback.
func(g IntentGate)ExecuteManualPartial(ctx context.Context,c control.Controller,p config.AdaptiveProfile,confirmation ManualPartialConfirmation,raw []byte,fingerprint string)(out ManualPartialResult,err error){
 if e:=ctx.Err();e!=nil{return out,e}
 v,e:=DecodeManualPartialEvidence(raw,fingerprint);if e!=nil{return out,e}
 review,e:=reviewManualPartialEvidence(v);if e!=nil{return out,e}
 if e=validateManualPartialConfirmation(review,confirmation);e!=nil{return out,e}
 if e=ctx.Err();e!=nil{return out,e}
 operation:=confirmation.Operation
 if e=g.partialAdapters(c);e!=nil{return out,e}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if fp!=v.ProfileFingerprint||g.Target4!=v.Target4||g.Target6!=v.Target6{return out,fmt.Errorf("manual partial execution profile or targets changed")}
 out.Operation=operation
 if operation==ManualPartialForwardStart{
  r,e:=g.ExecutePartialEntryObserved(ctx,c,p,*v.Initial,ExecutePartialForwardStart)
  out.Forward=&r;out.Complete=e==nil&&r.Complete&&r.Committed
  return out,e
 }
 r,e:=g.ExecutePartialSpecialistObserved(ctx,c,p,*v.Pending,PartialExecutionChoice(operation))
 out.Forward=r.Forward;out.Reverse=r.Reverse;out.Complete=e==nil&&r.Complete
 return out,e
}
