package control

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// PartialReverseGate corroborates the exact observed stage, immutable
// prior state, native scope and appropriate route proof under the lock.
// It must never change native configuration or the committed record.
type PartialReverseGate interface {
 AuditPartialReverse(context.Context,Record,PartialRemovalStageInspection,bool)(string,error)
}

type PartialReverseResult struct {
 Restored bool `json:"restored"`
 Complete bool `json:"complete"`
}

// PartialReverseObserved is an explicit, receipt-bound internal writer.
// Entry binds the advisory initial shape; resume binds the durable
// reverse journal. No automatic selection, state rewrite or native edit.
func(c Controller)PartialReverseObserved(ctx context.Context,runner systemio.Runner,g PartialReverseGate,digest string,observed *PartialRemovalStageInspection,resume bool)(out PartialReverseResult,err error){
 if runner==nil||g==nil||digest==""||resume!=(observed==nil){return out,fmt.Errorf("observed partial reverse adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(PartialReverseResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 pending,e:=c.Journal.Load();if e!=nil{return fail(e)}
 if e=checkObservedJournal(pending,&digest);e!=nil{return fail(e)}
 r:=*pending
 if r.PartialRemoval==nil||resume!=(r.PartialRemoval.Reverse!=nil){return fail(fmt.Errorf("partial reverse journal mode mismatch"))}
 savedDigest:=digest
 checkSaved:=func()error{
  j,e:=c.Journal.Load();if e!=nil{return e}
  return checkObservedJournal(j,&savedDigest)
 }
 save:=func(candidate Record)error{
  if e:=ctx.Err();e!=nil{return e}
  if e:=checkSaved();e!=nil{return e}
  if e:=c.Journal.Save(candidate);e!=nil{return e}
  got,e:=c.Journal.Load();if e!=nil{return e};if got==nil{return fmt.Errorf("partial reverse journal disappeared")}
  candidate.UpdatedUnix=got.UpdatedUnix
  x,e:=RecordFingerprint(candidate);if e!=nil{return e}
  y,e:=RecordFingerprint(*got);if e!=nil{return e}
  if x!=y{return fmt.Errorf("partial reverse journal changed after save")}
  r=*got;savedDigest=y
  return nil
 }
 check:=func(reversing bool)(PartialRemovalStageInspection,error){
  var stage PartialRemovalStageInspection
  if e:=ctx.Err();e!=nil{return stage,e}
  if e:=checkSaved();e!=nil{return stage,e}
  var e error
  if reversing{stage,e=InspectPendingPartialReverseStage(ctx,runner,r)}else{
   var plan PartialReversePlan
   if r.Identity==nil{return stage,fmt.Errorf("partial reverse identity missing")}
   plan,e=PlanPartialReverse(r,r.Identity.BeforeDigest)
   if e==nil{stage,e=InspectPartialReverseStage(ctx,runner,r,r.Identity.BeforeDigest,plan,nil)}
  }
  if e!=nil{return stage,e}
  boundary,e:=g.AuditPartialReverse(ctx,r,stage,reversing);if e!=nil{return stage,e}
  want:="retained_only"
  if reversing&&r.Phase!="partial_reverse_rules"&&r.Phase!="partial_reverse_swap"{want="restored"}
  if boundary!=want{return stage,fmt.Errorf("partial reverse proof boundary mismatch")}
  if e=checkSaved();e!=nil{return stage,e}
  return stage,ctx.Err()
 }
 audit:=func()error{_,e:=check(true);return e}
 if !resume{
  stage,e:=check(false);if e!=nil{return fail(e)}
  if !reflect.DeepEqual(*observed,stage){return fail(fmt.Errorf("observed partial reverse initial stage changed"))}
  candidate,e:=NewPartialReverseRecord(r,r.Identity.BeforeDigest,stage);if e!=nil{return fail(e)}
  if e=save(candidate);e!=nil{return fail(e)}
 }
 d:=firewall.Driver{Runner:runner}
 if e=audit();e!=nil{return fail(e)}
 for i,step:=range r.PartialRemoval.Reverse.Plan.Steps{
  if e=audit();e!=nil{return fail(e)}
  rows:=r.PartialRemoval.Reverse.Receipts
  if partialStatus(rows,i)=="complete"{continue}
  if i==len(rows){
   candidate,e:=AdvancePartialReverseReceipt(r,step.receiptName(),"started");if e!=nil{return fail(e)}
   if e=save(candidate);e!=nil{return fail(e)}
  }
  stage,e:=check(true);if e!=nil{return fail(e)}
  op,e:=BindPartialReverseOperation(r,stage);if e!=nil{return fail(e)}
  if op.Step!=step{return fail(fmt.Errorf("partial reverse operation changed"))}
  if op.RequiresRestoredProof&&(r.Phase=="partial_reverse_rules"||r.Phase=="partial_reverse_swap"){return fail(fmt.Errorf("restored proof required"))}
  proof:=step.Kind=="prove_restored"||step.Kind=="prove_final"
  if !proof&&!op.AlreadyApplied{
   switch step.Kind{
   case "restore_rule":e=kernelrules.Reconcile(ctx,runner,op.Rule.Family,op.RuleBefore,op.RuleAfter)
   case "attach_prior":e=d.AttachFirst(ctx,*op.Chain)
   case "detach_desired","release_guard":e=d.Detach(ctx,*op.Chain)
   case "remove_desired","remove_guard":e=d.RemoveDetachedChecked(ctx,*op.Chain,audit)
   default:e=fmt.Errorf("unknown partial reverse operation")
   }
   if e!=nil{return fail(e)}
  }
  after,e:=check(true);if e!=nil{return fail(e)}
  confirmed,e:=BindPartialReverseOperation(r,after);if e!=nil{return fail(e)}
  if confirmed.Step!=step||!proof&&!confirmed.AlreadyApplied{return fail(fmt.Errorf("partial reverse operation not verified: %s",step.receiptName()))}
  if step.Kind=="restore_rule"&&!reflect.DeepEqual(confirmed.RuleBefore,op.RuleAfter){return fail(fmt.Errorf("partial reverse rule target differs"))}
  if proof{
   if !reflect.DeepEqual(after.Plan.Ledger,r.Before){return fail(fmt.Errorf("partial reverse prior ledger differs"))}
   if step.Kind=="prove_final"&&!reflect.DeepEqual(after.Plan.Observed,r.Firewall.Before){return fail(fmt.Errorf("partial reverse final chains differ"))}
  }
  candidate,e:=AdvancePartialReverseReceipt(r,step.receiptName(),"complete");if e!=nil{return fail(e)}
  if e=save(candidate);e!=nil{return fail(e)}
 }
 stage,e:=check(true);if e!=nil{return fail(e)}
 if r.Phase!="partial_reverse_done"||!reflect.DeepEqual(stage.Plan.Ledger,r.Before)||!reflect.DeepEqual(stage.Plan.Observed,r.Firewall.Before){return fail(fmt.Errorf("partial reverse final evidence differs"))}
 if e=checkSaved();e!=nil{return fail(e)}
 if e=ctx.Err();e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Restored=true;out.Complete=true
 return out,nil
}
