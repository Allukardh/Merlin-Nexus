package cycle

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// PartialInspectionChoice deliberately names inspections, not writers.
// No default choice or fallback is provided.
type PartialInspectionChoice string

const (
 InspectPartialForward PartialInspectionChoice = "inspect_forward"
 InspectPartialReverseStart PartialInspectionChoice = "inspect_reverse_start"
 InspectPartialReverseResume PartialInspectionChoice = "inspect_reverse_resume"
)

type PartialSpecialistInspection struct {
 Choice PartialInspectionChoice `json:"choice"`
 Lifecycle *LifecycleInspection `json:"lifecycle,omitempty"`
 Forward *PartialRemovalPendingInspection `json:"forward,omitempty"`
 Reverse *PartialReverseInspection `json:"reverse,omitempty"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func partialChoiceAllowed(expected LifecycleInspection,choice PartialInspectionChoice)bool{
 d:=expected.Partial
 if expected.Proposal.Action!="blocked"||expected.Proposal.ApplyEnabled||expected.Proposal.NeedsSample||expected.BootID==""||expected.CommittedDigest==""||expected.PendingDigest==""||expected.IntentFingerprint==""||d==nil||!d.StructuralComplete||d.ApplyEnabled||d.Stage.ApplyEnabled||d.Phase!=expected.PendingPhase||d.JournalFingerprint!=expected.PendingDigest{return false}
 switch choice{
 case InspectPartialForward,InspectPartialReverseStart,InspectPartialReverseResume:
 default:return false
 }
 for _,v:=range d.Inspections{if v==string(choice){return true}}
 return false
}

// InspectPartialSpecialist binds a caller's explicit selection to the
// exact original lifecycle observation, including live receipt shape.
// All observations run under one control lock. Failure of the selected
// specialist never invokes another, and no mutation API is called.
func(g IntentGate)InspectPartialSpecialist(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection,choice PartialInspectionChoice)(out PartialSpecialistInspection,err error){
 if !partialChoiceAllowed(expected,choice){return out,fmt.Errorf("explicit eligible partial inspection choice required")}
 if e:=g.partialAdapters(c);e!=nil{return out,e}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out=PartialSpecialistInspection{}}}()
 return g.inspectPartialSpecialistLocked(ctx,c,p,expected,choice)
}

// Caller holds the control lock. The explicit writer's first audit can
// repeat the same selection without recursively acquiring that lock.
func(g IntentGate)inspectPartialSpecialistLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection,choice PartialInspectionChoice)(out PartialSpecialistInspection,err error){
 defer func(){if err!=nil{out=PartialSpecialistInspection{}}}()
 if !partialChoiceAllowed(expected,choice){return out,fmt.Errorf("explicit eligible partial inspection choice required")}
 if e:=ctx.Err();e!=nil{return out,e}
 got,e:=g.MetadataGate.inspectLifecycleLocked(ctx,c,p,"","");if e!=nil{return out,e}
 if !reflect.DeepEqual(got,expected)||!partialChoiceAllowed(got,choice){return out,fmt.Errorf("partial lifecycle observation changed")}
 var stage control.PartialRemovalStageInspection
 switch choice{
 case InspectPartialForward:
  v,e:=g.inspectPendingPartialRemovalLocked(ctx,c,p,got.PendingDigest);if e!=nil{return out,e}
  if !v.EvidenceComplete||v.ApplyEnabled||v.JournalFingerprint!=got.PendingDigest||v.Phase!=got.PendingPhase||v.CommittedSide!=got.Partial.CommittedSide||v.Mode!=got.Partial.Mode||!v.Routes.Retained.Complete{return out,fmt.Errorf("selected forward evidence incomplete")}
  if v.ProofBoundary!="retained_only"&&!v.Routes.Complete{return out,fmt.Errorf("selected forward combined proof incomplete")}
  stage=v.Stage;out.Forward=&v
 case InspectPartialReverseStart,InspectPartialReverseResume:
  v,e:=g.inspectPartialReverseLocked(ctx,c,p,got.PendingDigest,choice==InspectPartialReverseResume);if e!=nil{return out,e}
  if v.Plan==nil||!v.EvidenceComplete||v.ApplyEnabled||v.JournalFingerprint!=got.PendingDigest||!v.Retained.Complete{return out,fmt.Errorf("selected reverse evidence incomplete")}
  if v.ProofBoundary=="restored"&&!v.Restored.Complete{return out,fmt.Errorf("selected reverse restored proof incomplete")}
  stage=v.Stage;out.Reverse=&v
 default:return out,fmt.Errorf("unknown partial inspection")
 }
 if !reflect.DeepEqual(stage,got.Partial.Stage){return out,fmt.Errorf("selected partial stage differs from lifecycle")}
 again,e:=g.MetadataGate.inspectLifecycleLocked(ctx,c,p,"","");if e!=nil{return out,e}
 if !reflect.DeepEqual(got,again){return out,fmt.Errorf("partial lifecycle evidence changed during specialist inspection")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Choice=choice;out.Lifecycle=&again;out.EvidenceComplete=true
 return out,nil
}
