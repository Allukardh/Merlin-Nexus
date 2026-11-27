package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

// PartialExecutionChoice is distinct from a read-only inspection choice.
// No default, automatic fallback, or worker/CLI dispatch is defined.
type PartialExecutionChoice string

const (
 ExecutePartialForwardResume PartialExecutionChoice = "resume_partial_forward"
 ExecutePartialReverseStart PartialExecutionChoice = "start_partial_reverse"
 ExecutePartialReverseResume PartialExecutionChoice = "resume_partial_reverse"
)

type PartialExecutionResult struct {
 Choice PartialExecutionChoice `json:"choice"`
 Forward *control.ForwardResult `json:"forward,omitempty"`
 Reverse *control.PartialReverseResult `json:"reverse,omitempty"`
 Complete bool `json:"complete"`
}

func partialExecutionAllowed(selected PartialSpecialistInspection,choice PartialExecutionChoice)bool{
 if selected.Lifecycle==nil||!selected.EvidenceComplete||selected.ApplyEnabled||!partialChoiceAllowed(*selected.Lifecycle,selected.Choice){return false}
 switch choice{
 case ExecutePartialForwardResume:
  return selected.Choice==InspectPartialForward&&selected.Forward!=nil&&selected.Reverse==nil
 case ExecutePartialReverseStart:
  return selected.Choice==InspectPartialReverseStart&&selected.Reverse!=nil&&selected.Forward==nil
 case ExecutePartialReverseResume:
  return selected.Choice==InspectPartialReverseResume&&selected.Reverse!=nil&&selected.Forward==nil
 }
 return false
}

// The controller owns the writer lock. Bind the entire selected
// observation in its first audit, before receipts or kernel writes.
// After admission, use the existing phase-specific audits; the original
// stage is expected to change as the transaction advances.
type partialExecutionBinding struct {
 g IntentGate
 c control.Controller
 p config.AdaptiveProfile
 selected PartialSpecialistInspection
 admitted bool
}
func(b *partialExecutionBinding)admit(ctx context.Context,r control.Record,stage control.PartialRemovalStageInspection)error{
 if b.admitted{return nil}
 x,e:=control.RecordFingerprint(r);if e!=nil{return e}
 expected:=b.selected.Lifecycle
 if x!=expected.PendingDigest||!reflect.DeepEqual(stage,expected.Partial.Stage){return fmt.Errorf("selected partial execution stage changed")}
 fresh,e:=b.g.inspectPartialSpecialistLocked(ctx,b.c,b.p,*expected,b.selected.Choice);if e!=nil{return e}
 if !reflect.DeepEqual(fresh,b.selected){return fmt.Errorf("selected partial execution evidence changed")}
 if e=ctx.Err();e!=nil{return e}
 b.admitted=true
 return nil
}

type boundPartialForwardGate struct{
 partialRemovalGate
 binding *partialExecutionBinding
}
func(t *boundPartialForwardGate)AuditPartial(ctx context.Context,r control.Record,stage control.PartialRemovalStageInspection)(string,error){
 if !t.binding.admitted{
  if e:=t.binding.admit(ctx,r,stage);e!=nil{return "",e}
  // The selected inspection already performed the complete forward audit.
  return t.binding.selected.Forward.CommittedSide,ctx.Err()
 }
 return t.partialRemovalGate.AuditPartial(ctx,r,stage)
}

type boundPartialReverseGate struct{
 partialReverseGate
 binding *partialExecutionBinding
}
func(t *boundPartialReverseGate)AuditPartialReverse(ctx context.Context,r control.Record,stage control.PartialRemovalStageInspection,resume bool)(string,error){
 if !t.binding.admitted{
  if resume!=(t.binding.selected.Choice==InspectPartialReverseResume){return "",fmt.Errorf("selected reverse execution mode changed")}
  if e:=t.binding.admit(ctx,r,stage);e!=nil{return "",e}
  return t.binding.selected.Reverse.ProofBoundary,ctx.Err()
 }
 return t.partialReverseGate.AuditPartialReverse(ctx,r,stage,resume)
}

// ExecutePartialSpecialistObserved is an explicit internal writer for a
// selected pending recovery only. It cannot start a new forward plan.
// Revalidation is inside the writer lock, not a preflight race window.
// Errors preserve the chosen specialist's result; never try another.
func(g IntentGate)ExecutePartialSpecialistObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,selected PartialSpecialistInspection,choice PartialExecutionChoice)(out PartialExecutionResult,err error){
 if !partialExecutionAllowed(selected,choice){return out,fmt.Errorf("explicit matching partial execution choice required")}
 if e:=g.partialAdapters(c);e!=nil{return out,e}
 b:=&partialExecutionBinding{g:g,c:c,p:p,selected:selected}
 digest:=selected.Lifecycle.PendingDigest
 out.Choice=choice
 switch choice{
 case ExecutePartialForwardResume:
  gate:=&boundPartialForwardGate{partialRemovalGate:partialRemovalGate{g:g,c:c,p:p},binding:b}
  v,e:=c.PartialRemovalObserved(ctx,g.Runner,gate,digest,true)
  out.Forward=&v;out.Complete=e==nil&&v.Complete&&v.Committed
  return out,e
 case ExecutePartialReverseStart,ExecutePartialReverseResume:
  resume:=choice==ExecutePartialReverseResume
  gate:=&boundPartialReverseGate{partialReverseGate:partialReverseGate{g:g,c:c,p:p,expected:selected.Reverse.Plan},binding:b}
  var stage *control.PartialRemovalStageInspection
  if !resume{stage=&selected.Reverse.Stage}
  v,e:=c.PartialReverseObserved(ctx,g.Runner,gate,digest,stage,resume)
  out.Reverse=&v;out.Complete=e==nil&&v.Complete&&v.Restored
  return out,e
 }
 return out,fmt.Errorf("unknown partial execution choice")
}
