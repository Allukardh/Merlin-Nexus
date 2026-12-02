package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type initialRollbackStep struct{
 Kind,Name string
 WasInterrupted bool
}
type initialRollbackPlan struct{
 Evidence control.InitialRollbackEvidence
 Steps []initialRollbackStep
}

// Reverse exact observed effects, not a fabricated prior policy. An
// interrupted present effect is explicitly distinguished from ownership
// confirmed by the original receipt; absent effects are not removed.
func initialReverseSteps(source control.CapabilityJournal,present bool)[]initialRollbackStep{
 var steps []initialRollbackStep
 for _,group:=range []struct{kind string;rows []control.StageEvidence}{{"attach",source.InitialAttachments},{"rule",source.InitialRules}}{
  for i:=len(group.rows)-1;i>=0;i--{
   v:=group.rows[i]
   if v.Status=="started"&&!present{continue}
   steps=append(steps,initialRollbackStep{Kind:group.kind,Name:v.Name,WasInterrupted:v.Status=="started"})
  }
 }
 return steps
}

func planInitialRollback(j control.CapabilityJournal,v initialApplicationReview)(initialRollbackPlan,error){
 var zero initialRollbackPlan
 if err:=validateInitialCapabilityStages(j);err!=nil{return zero,err}
 if j.Phase!="capability_initial_rules"&&j.Phase!="capability_initial_attach"{return zero,fmt.Errorf("initial application required")}
 d,err:=control.CapabilityJournalFingerprint(j)
 if err!=nil||d!=v.JournalFingerprint||v.Scope.captureDigest==([32]byte{})||v.Scope.BootID!=j.Identity.BootID||v.Scope.ObservedUnix<j.UpdatedUnix||
  v.Kernel.Guard4!=runtime.CapabilityGuardAttached||v.Kernel.Guard6!=runtime.CapabilityGuardAttached{return zero,fmt.Errorf("rollback review binding invalid")}
 effect:=initialInterruptedEffect{}
 for _,group:=range []struct{kind string;rows []control.StageEvidence}{{"attach",j.InitialAttachments},{"rule",j.InitialRules}}{
  for _,row:=range group.rows{if row.Status=="started"{effect=initialInterruptedEffect{Kind:group.kind,Name:row.Name,Present:v.Kernel.InitialEffect.Present}}}
 }
 if effect!=v.Kernel.InitialEffect{return zero,fmt.Errorf("rollback interrupted effect mismatch")}
 evidence:=control.InitialRollbackEvidence{SourcePhase:j.Phase,SourceUnix:j.UpdatedUnix,SourceDigest:d,CaptureDigest:fmt.Sprintf("%x",v.Scope.captureDigest),InterruptedPresent:effect.Present}
 return initialRollbackPlan{Evidence:evidence,Steps:initialReverseSteps(j,effect.Present)},nil
}

func initialRollbackPlanFromJournal(j control.CapabilityJournal)(initialRollbackPlan,error){
 var zero initialRollbackPlan
 if err:=validateInitialCapabilityStages(j);err!=nil{return zero,err}
 source,err:=j.InitialRollbackSource();if err!=nil{return zero,err}
 return initialRollbackPlan{Evidence:*j.InitialRollback,Steps:initialReverseSteps(source,j.InitialRollback.InterruptedPresent)},nil
}

// Approval is an explicit trusted, bounded, read-only decision seam.
// No native authority producer is installed. This only records a
// decision, never confirms the interrupted effect or mutates the kernel.
type initialRollbackApprover func(context.Context,initialRollbackPlan)error

func(g MetadataGate)beginInitialRollbackLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string,approve initialRollbackApprover,maxAge int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if approve==nil||maxAge<=0||maxAge>900{return zero,fmt.Errorf("explicit initial rollback approval required")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return zero,err}
 if g.Clock==nil||g.Files==nil{return zero,fmt.Errorf("missing rollback adapters")}
 start:=g.Clock().Unix()
 if start<j.UpdatedUnix{return zero,fmt.Errorf("rollback clock predates journal")}
 first,err:=g.inspectInitialApplicationReviewLocked(ctx,c,p,expected);if err!=nil{return zero,err}
 plan,err:=planInitialRollback(j,first);if err!=nil{return zero,err}
 // The callback gets its own slice. It cannot modify the decision saved.
 offered:=plan;offered.Steps=append([]initialRollbackStep(nil),plan.Steps...)
 if err=approve(ctx,offered);err!=nil{return zero,err}
 again,err:=g.inspectInitialApplicationReviewLocked(ctx,c,p,expected);if err!=nil{return zero,err}
 nextPlan,err:=planInitialRollback(j,again);if err!=nil{return zero,err}
 now:=g.Clock().Unix()
 if now<start||now-start>maxAge||again.Scope.ObservedUnix<first.Scope.ObservedUnix||again.Scope.ObservedUnix>now||!reflect.DeepEqual(plan,nextPlan){return zero,fmt.Errorf("rollback approval expired or scope changed")}
 again.Scope.ObservedUnix=first.Scope.ObservedUnix
 if !reflect.DeepEqual(first,again){return zero,fmt.Errorf("rollback review changed")}
 boot,err:=runtime.BootID(g.Files);if err!=nil{return zero,err}
 if boot!=j.Identity.BootID{return zero,runtime.ErrDifferentBoot}
 return advanceInitialPreparationFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},expected,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_rollback"},now,func(current control.CapabilityJournal,observed string,step CapabilityJournalStep,n int64)(control.CapabilityJournal,error){
  if !reflect.DeepEqual(current,j)||observed!=plan.Evidence.SourceDigest||n<current.UpdatedUnix||step.Kind!="phase"||step.Phase!="capability_initial_rollback"||step.Name!=""||step.Status!=""{return zero,fmt.Errorf("rollback source changed")}
  next:=current
  next.Phase=step.Phase;next.UpdatedUnix=n;next.InitialRollback=&plan.Evidence
  if err:=validateInitialCapabilityStages(next);err!=nil{return zero,err}
  return next,nil
 })
}
