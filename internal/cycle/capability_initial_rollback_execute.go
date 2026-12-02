package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type initialRollbackShape struct{
 attachments,rules int
 pending initialRollbackStep
}
func initialRollbackExpected(j control.CapabilityJournal)(initialRollbackShape,error){
 var shape initialRollbackShape
 plan,err:=initialRollbackPlanFromJournal(j);if err!=nil{return shape,err}
 for _,step:=range plan.Steps{if step.Kind=="attach"{shape.attachments++}else{shape.rules++}}
 for i,v:=range j.InitialRollback.Removals{
  step:=plan.Steps[i]
  if v.Status=="started"{shape.pending=step;break}
  if step.Kind=="attach"{shape.attachments--}else{shape.rules--}
 }
 return shape,nil
}

func(g MetadataGate)inspectInitialRollbackLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(initialApplicationReview,error){
 var zero initialApplicationReview
 var k CapabilityKernelObservation
 scope,err:=g.inspectInitialPreparationKernelLocked(ctx,c,p,expected,"",false,true,&k);if err!=nil{return zero,err}
 if k.Guard4!=runtime.CapabilityGuardAttached||k.Guard6!=runtime.CapabilityGuardAttached{return zero,fmt.Errorf("both rollback guards required")}
 return initialApplicationReview{JournalFingerprint:expected,Scope:scope,Kernel:k},nil
}

func advanceInitialRollbackRemoval(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 plan,err:=initialRollbackPlanFromJournal(current);if err!=nil{return zero,err}
 d,err:=control.CapabilityJournalFingerprint(current)
 if err!=nil||d!=observed||now<current.UpdatedUnix||step.Kind!="reverse"||step.Phase!=""{return zero,fmt.Errorf("invalid rollback receipt advance")}
 raw,err:=control.EncodeCapabilityJournal(current);if err!=nil{return zero,err}
 next,err:=control.DecodeCapabilityJournal(raw);if err!=nil{return zero,err}
 next.UpdatedUnix=now
 var names []string
 for _,v:=range plan.Steps{names=append(names,v.Name)}
 if err=advanceCapabilityReceipt(&next.InitialRollback.Removals,names,[]string{"removed"},step);err!=nil{return zero,err}
 if err=validateInitialCapabilityStages(next);err!=nil{return zero,err}
 return next,nil
}

// Fresh trusted approval of the exact current next removal, including
// whether an interrupted reverse effect is still present. No native
// authority producer; this is not approval to release either guard.
type initialRollbackRemovalApproval struct{
 JournalFingerprint,CaptureDigest string
 Step initialRollbackStep
 Started,Present bool
}
type initialRollbackRemovalApprover func(context.Context,initialRollbackRemovalApproval)error

func(g MetadataGate)rollbackInitialOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string,approve initialRollbackRemovalApprover,maxAge int64)(bool,error){
 if approve==nil||maxAge<=0||maxAge>900||g.Clock==nil||g.Files==nil{return false,fmt.Errorf("explicit current rollback approval required")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 plan,err:=initialRollbackPlanFromJournal(j);if err!=nil{return false,err}
 start:=g.Clock().Unix();last:=start
 stamp:=func()(int64,error){
  if err:=ctx.Err();err!=nil{return 0,err}
  n:=g.Clock().Unix();if n<last||n<j.UpdatedUnix||n-start>maxAge{return 0,fmt.Errorf("rollback observation or approval expired")};last=n
  boot,err:=runtime.BootID(g.Files);if err!=nil{return 0,err};if boot!=j.Identity.BootID{return 0,runtime.ErrDifferentBoot}
  return n,nil
 }
 audit:=func()(initialApplicationReview,error){
  var zero initialApplicationReview
  if _,err:=stamp();err!=nil{return zero,err}
  v,err:=g.inspectInitialRollbackLocked(ctx,c,p,expected);if err!=nil{return zero,err}
  n,err:=stamp();if err!=nil{return zero,err}
  if v.Scope.ObservedUnix<j.UpdatedUnix||v.Scope.ObservedUnix>n{return zero,fmt.Errorf("rollback observation time mismatch")}
  return v,nil
 }
 advance:=func(name,status string)error{
  n,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialPreparationFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},expected,CapabilityJournalStep{Kind:"reverse",Name:name,Status:status},n,advanceInitialRollbackRemoval)
  if err!=nil{return err};j=next;expected,err=control.CapabilityJournalFingerprint(j);return err
 }
 first,err:=audit();if err!=nil{return false,err}
 rows:=j.InitialRollback.Removals
 i:=len(rows);started:=i>0&&rows[i-1].Status=="started";if started{i--}
 if i==len(plan.Steps){return true,nil}
 if len(rows)==0&&fmt.Sprintf("%x",first.Scope.captureDigest)!=plan.Evidence.CaptureDigest{return false,fmt.Errorf("approved original rollback capture changed")}
 step:=plan.Steps[i]
 present:=true
 if started{
  v:=first.Kernel.InitialEffect
  if v.Kind!=step.Kind||v.Name!=step.Name{return false,fmt.Errorf("rollback started effect mismatch")}
  present=v.Present
 }
 offered:=initialRollbackRemovalApproval{JournalFingerprint:expected,CaptureDigest:fmt.Sprintf("%x",first.Scope.captureDigest),Step:step,Started:started,Present:present}
 if err=approve(ctx,offered);err!=nil{return false,err}
 again,err:=audit();if err!=nil{return false,err}
 if again.Scope.ObservedUnix<first.Scope.ObservedUnix{return false,fmt.Errorf("rollback observation regressed")}
 again.Scope.ObservedUnix=first.Scope.ObservedUnix
 if !reflect.DeepEqual(first,again){return false,fmt.Errorf("approved rollback scope changed")}
 if !started{if err=advance(step.Name,"started");err!=nil{return false,err}}
 pre,err:=audit();if err!=nil{return false,err}
 if pre.Scope.captureDigest!=first.Scope.captureDigest||pre.Kernel.InitialEffect!=(initialInterruptedEffect{Kind:step.Kind,Name:step.Name,Present:present}){return false,fmt.Errorf("rollback effect changed after approval")}
 if present{
  if _,err=stamp();err!=nil{return false,err}
  if step.Kind=="attach"{
   found:=false
   for _,chain:=range j.Firewall.After.Final{if chain.Name==step.Name{
    found=true
    err=(firewall.Driver{Runner:g.Runner}).Detach(ctx,chain)
    break
   }}
   if !found{return false,fmt.Errorf("rollback chain not found")}
  }else{
   rules:=pre.Kernel.Ledger.IPv6
   if len(rules)==0||fmt.Sprint(rules[len(rules)-1].Priority)!=step.Name{return false,fmt.Errorf("rollback rule not last")}
   err=kernelrules.Reconcile(ctx,g.Runner,kernelrules.V6,rules,rules[:len(rules)-1])
  }
  if err!=nil{return false,err}
 }
 post,err:=audit();if err!=nil{return false,err}
 if post.Kernel.InitialEffect!=(initialInterruptedEffect{Kind:step.Kind,Name:step.Name}){return false,fmt.Errorf("rollback removal not exactly absent")}
 if err=advance(step.Name,"removed");err!=nil{return false,err}
 if _,err=audit();err!=nil{return false,err}
 return len(j.InitialRollback.Removals)==len(plan.Steps),nil
}
