package control

import(
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type InitialAbortGate interface{
 PrepareAbort(context.Context,Record)(Record,error)
 AuditAbort(context.Context,Record,InitialAbortStageInspection)error
}
type InitialAbortResult struct{
 Complete bool `json:"complete"`
}

// AbortInitialObserved starts or resumes only an explicitly observed
// guarded abort. No committed state save, native edit, automatic fallback
// or event acknowledgement belongs to this controller.
func(c Controller)AbortInitialObserved(ctx context.Context,runner systemio.Runner,g InitialAbortGate,digest string,resume bool)(out InitialAbortResult,err error){
 if runner==nil||g==nil||digest==""{return out,fmt.Errorf("observed abort adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(InitialAbortResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 pending,e:=c.Journal.Load();if e!=nil{return fail(e)}
 if e=checkObservedJournal(pending,&digest);e!=nil{return fail(e)}
 r:=*pending
 if resume{
  if r.InitialAbort==nil||!IsInitialAbortPhase(r.Phase){return fail(fmt.Errorf("pending initial abort required"))}
 }else{
  if !GuardedInitialAbortPhase(r.Phase)||r.InitialAbort!=nil{return fail(fmt.Errorf("eligible original activation required"))}
  r,e=g.PrepareAbort(ctx,r);if e!=nil{return fail(e)}
  if r.Phase!="activate_abort_detach"||r.InitialAbort==nil||r.InitialAbort.OriginalFingerprint!=digest||len(r.InitialAbort.Detached)+len(r.InitialAbort.Released)+len(r.InitialAbort.Removed)!=0{return fail(fmt.Errorf("invalid initial abort proposal"))}
  if e=r.Validate();e!=nil{return fail(e)}
  if _,e=InspectPendingInitialAbortStage(ctx,runner,r);e!=nil{return fail(e)}
 }
 save:=func()error{
  if e:=ctx.Err();e!=nil{return e}
  if e:=c.Journal.Save(r);e!=nil{return e}
  got,e:=c.Journal.Load();if e!=nil{return e};if got==nil{return fmt.Errorf("initial abort journal disappeared")}
  r.UpdatedUnix=got.UpdatedUnix
  x,e:=RecordFingerprint(r);if e!=nil{return e}
  y,e:=RecordFingerprint(*got);if e!=nil{return e}
  if x!=y{return fmt.Errorf("initial abort journal changed after save")}
  r=*got
  return nil
 }
 if !resume{
  current,e:=c.Journal.Load();if e!=nil{return fail(e)}
  if e=checkObservedJournal(current,&digest);e!=nil{return fail(e)}
  if e=save();e!=nil{return fail(e)}
 }
 check:=func()(InitialAbortStageInspection,error){
  v,e:=InspectPendingInitialAbortStage(ctx,runner,r);if e!=nil{return v,e}
  if e=g.AuditAbort(ctx,r,v);e!=nil{return v,e}
  return v,ctx.Err()
 }
 phase:=func(p string)error{r.Phase=p;return save()}
 d:=firewall.Driver{Runner:runner}
 if _,e=check();e!=nil{return fail(e)}
 // Each receipt precedes its exact operation. Re-observe all other
 // objects before and after it. A durable started receipt alone can
 // explain an already completed operation on resume.
 operate:=func(kind string,chains []firewall.Chain)error{
  for i,v:=range chains{
   receipts:=func()*[]StageEvidence{
    switch kind{case "detached":return &r.InitialAbort.Detached;case "released":return &r.InitialAbort.Released;default:return &r.InitialAbort.Removed}
   }
   if _,e:=check();e!=nil{return e}
   if i<len(*receipts())&&(*receipts())[i].Status==kind{continue}
   if i==len(*receipts()){
    *receipts()=append(*receipts(),StageEvidence{Name:v.Name,Status:"started"})
    if e:=save();e!=nil{return e}
   }
   o,e:=check();if e!=nil{return e}
   if kind=="removed"{
    if o.Chains[v.Name].Exists{if e=d.RemoveDetachedChecked(ctx,v,func()error{_,e:=check();return e});e!=nil{return e}}
   }else if o.Chains[v.Name].Attached{if e=d.Detach(ctx,v);e!=nil{return e}}
   o,e=check();if e!=nil{return e}
   if o.Chains[v.Name].Attached||kind=="removed"&&o.Chains[v.Name].Exists{return fmt.Errorf("initial abort operation not verified")}
   (*receipts())[i].Status=kind
   if e=save();e!=nil{return e}
  }
  return nil
 }
 if r.Phase=="activate_abort_detach"{
  if e=operate("detached",r.Firewall.After.Final[:len(r.InitialAbort.InitialAttached)]);e!=nil{return fail(e)}
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_abort_rules");e!=nil{return fail(e)}
 }
 if r.Phase=="activate_abort_rules"{
  for{
   o,e:=check();if e!=nil{return fail(e)}
   live:=o.Plan.Ledger.IPv6
   if len(live)==0{break}
   want:=append([]kernelrules.Rule(nil),live[1:]...)
   if e=kernelrules.Reconcile(ctx,runner,kernelrules.V6,live,want);e!=nil{return fail(e)}
   next,e:=check();if e!=nil{return fail(e)}
   if !reflect.DeepEqual(next.Plan.Ledger.IPv6,want){return fail(fmt.Errorf("initial abort ledger changed between deletions"))}
  }
  if e=phase("activate_abort_verify");e!=nil{return fail(e)}
 }
 if r.Phase=="activate_abort_verify"{
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_abort_release");e!=nil{return fail(e)}
 }
 if r.Phase=="activate_abort_release"{
  if e=operate("released",r.Firewall.After.Temporary);e!=nil{return fail(e)}
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_abort_cleanup");e!=nil{return fail(e)}
 }
 if r.Phase!="activate_abort_cleanup"{return fail(fmt.Errorf("unexpected initial abort phase"))}
 all,e:=r.plannedChains();if e!=nil{return fail(e)}
 if e=operate("removed",all);e!=nil{return fail(e)}
 o,e:=check();if e!=nil{return fail(e)}
 if len(o.Plan.Observed)!=0||len(o.Plan.Ledger.IPv4)+len(o.Plan.Ledger.IPv6)!=0{return fail(fmt.Errorf("initial abort objects remain"))}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
