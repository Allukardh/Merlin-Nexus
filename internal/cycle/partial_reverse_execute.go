package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

// ExecutePartialReverseObserved consumes a complete advisory observation
// of an eligible restorable forward origin. No lifecycle or worker calls
// this API; it is exercised only by the offline simulator.
func(g IntentGate)ExecutePartialReverseObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,observed PartialReverseInspection)(control.PartialReverseResult,error){
 if observed.Plan==nil||!observed.EvidenceComplete||!observed.Retained.Complete||observed.ApplyEnabled||observed.Plan.ApplyEnabled||observed.ProofBoundary!="retained_only"||observed.JournalFingerprint==""||observed.JournalFingerprint!=observed.Plan.OriginFingerprint{
  return control.PartialReverseResult{},fmt.Errorf("complete observed partial reverse origin required")
 }
 t:=&partialReverseGate{g:g,c:c,p:p,expected:observed.Plan}
 if e:=t.validate();e!=nil{return control.PartialReverseResult{},e}
 return c.PartialReverseObserved(ctx,g.Runner,t,observed.JournalFingerprint,&observed.Stage,false)
}

// ResumePartialReverseObserved accepts only the exact current durable
// reverse journal fingerprint, never a forward-origin fingerprint.
func(g IntentGate)ResumePartialReverseObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.PartialReverseResult,error){
 t:=&partialReverseGate{g:g,c:c,p:p}
 if e:=t.validate();e!=nil{return control.PartialReverseResult{},e}
 return c.PartialReverseObserved(ctx,g.Runner,t,digest,nil,true)
}

type partialReverseGate struct{
 g IntentGate
 c control.Controller
 p config.AdaptiveProfile
 expected *control.PartialReversePlan
}
func(t *partialReverseGate)validate()error{
 g,c:=t.g,t.c
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return fmt.Errorf("incomplete partial reverse adapters")}
 return nil
}
func(t *partialReverseGate)AuditPartialReverse(ctx context.Context,r control.Record,stage control.PartialRemovalStageInspection,resume bool)(string,error){
 x,e:=control.RecordFingerprint(r);if e!=nil{return "",e}
 v,e:=t.g.inspectPartialReverseLocked(ctx,t.c,t.p,x,resume);if e!=nil{return "",e}
 if v.Plan==nil||!v.EvidenceComplete||!v.Retained.Complete||v.ApplyEnabled||v.JournalFingerprint!=x||!reflect.DeepEqual(v.Stage,stage){return "",fmt.Errorf("partial reverse stage or evidence changed")}
 if t.expected!=nil&&!reflect.DeepEqual(*t.expected,*v.Plan){return "",fmt.Errorf("observed partial reverse plan changed")}
 if v.ProofBoundary=="restored"&&!v.Restored.Complete{return "",fmt.Errorf("partial reverse restored proof required")}
 return v.ProofBoundary,nil
}
