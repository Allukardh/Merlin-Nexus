package control

import(
 "context"
 "errors"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Cancellation receipts are separate from creation and guard receipts.
// Only the confirmed creation prefix may be removed, in recorded order.
func(r Record)validateCancellation()error{
 if r.Phase!="activate_cancel"{
  if len(r.Cancellation)!=0{return fmt.Errorf("cancellation receipts outside cancellation phase")}
  return nil
 }
 if r.Activation==nil||len(r.Activation.Guards)!=0{return fmt.Errorf("cancellation requires pre-guard activation")}
 confirmed:=0
 for _,s:=range r.Stages{
  switch s.Status{
  case "created_complete":confirmed++
  case "started": // validation of stages restricts this to the last entry.
  default:return fmt.Errorf("ambiguous creation cannot be cancelled")
  }
 }
 if len(r.Cancellation)>confirmed{return fmt.Errorf("too many cancellation receipts")}
 for i,s:=range r.Cancellation{
  if s.Name!=r.Stages[i].Name||(s.Status!="started"&&s.Status!="removed")||(i<len(r.Cancellation)-1&&s.Status!="removed"){return fmt.Errorf("invalid ordered cancellation evidence")}
 }
 return nil
}

type CancellationGate interface{
 AuditCancellation(context.Context,Record,DetachedPlan)error
}
type CancellationResult struct{
 Complete bool `json:"complete"`
 Removed []string `json:"removed,omitempty"`
}

func observeCancellation(ctx context.Context,runner systemio.Runner,r Record)(forwardObservation,error){
 o:=forwardObservation{chains:map[string]firewall.Observation{}}
 if e:=r.Validate();e!=nil{return o,e}
 if r.Activation==nil||(r.Phase!="activate_prepare"&&r.Phase!="activate_cancel")||len(r.Activation.Guards)!=0{return o,fmt.Errorf("cancellation requires untouched pre-guard phase")}
 a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return o,e}
 b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return o,e}
 if e=(kernelrules.Ledger{}).Verify(a,b);e!=nil{return o,e}
 all,e:=r.plannedChains();if e!=nil{return o,e}
 d:=firewall.Driver{Runner:runner}
 for i,v:=range all{
  obs,e:=d.Inspect(ctx,v);if e!=nil{return o,e}
  o.chains[v.Name]=obs
  if obs.Attached{return o,fmt.Errorf("refuse attached initial chain %s",v.Name)}
  if i>=len(r.Stages)||r.Stages[i].Status=="started"{
   if obs.Exists{return o,fmt.Errorf("unconfirmed chain exists: %s",v.Name)}
   continue
  }
  if r.Stages[i].Status!="created_complete"{return o,fmt.Errorf("ambiguous creation: %s",v.Name)}
  if i<len(r.Cancellation){
   switch r.Cancellation[i].Status{
   case "removed":if obs.Exists{return o,fmt.Errorf("removed chain reappeared: %s",v.Name)}
   case "started": // Exact detached shrinking prefix or absence after durable attempt.
   default:return o,fmt.Errorf("invalid cancellation receipt")
   }
  }else if !obs.Complete{return o,fmt.Errorf("confirmed unattempted chain changed: %s",v.Name)}
  if obs.Exists{v.Rules=v.Rules[:obs.PrefixLength];o.plan.Observed=append(o.plan.Observed,v)}
 }
 return o,ctx.Err()
}

// CancelInitial is explicit, never dispatched by the normal worker.
// It may delete only confirmed detached initial objects, never attach/detach
// a jump, write policy rules, change native intent or save committed state.
func(c Controller)CancelInitial(ctx context.Context,runner systemio.Runner,g CancellationGate,digest string)(out CancellationResult,err error){
 if runner==nil||g==nil||digest==""{return out,fmt.Errorf("observed cancellation adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(CancellationResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 pending,e:=c.Journal.Load();if e!=nil{return fail(e)}
 if pending==nil{return fail(fmt.Errorf("observed cancellation journal disappeared"))}
 rec:=*pending
 got,e:=RecordFingerprint(rec);if e!=nil{return fail(e)}
 if got!=digest{return fail(fmt.Errorf("observed cancellation journal changed"))}
 check:=func()(forwardObservation,error){
  o,e:=observeCancellation(ctx,runner,rec);if e!=nil{return o,e}
  if e=g.AuditCancellation(ctx,rec,o.plan);e!=nil{return o,e}
  return o,ctx.Err()
 }
 if _,e=check();e!=nil{return fail(e)}
 if rec.Phase=="activate_prepare"{
  rec.Phase="activate_cancel"
  if e=c.Journal.Save(rec);e!=nil{return fail(e)}
 }
 all,e:=rec.plannedChains();if e!=nil{return fail(e)}
 d:=firewall.Driver{Runner:runner}
 for i,s:=range rec.Stages{
  if s.Status=="started"{break}
  if _,e=check();e!=nil{return fail(e)}
  if i<len(rec.Cancellation)&&rec.Cancellation[i].Status=="removed"{out.Removed=append(out.Removed,s.Name);continue}
  if i==len(rec.Cancellation){
   rec.Cancellation=append(rec.Cancellation,StageEvidence{Name:s.Name,Status:"started"})
   if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=d.RemoveDetached(ctx,all[i]);e!=nil{return fail(e)}
  o,e:=check();if e!=nil{return fail(e)}
  if o.chains[s.Name].Exists{return fail(fmt.Errorf("cancellation deletion not verified"))}
  rec.Cancellation[i].Status="removed"
  if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  out.Removed=append(out.Removed,s.Name)
 }
 o,e:=check();if e!=nil{return fail(e)}
 if len(o.plan.Observed)!=0{return fail(fmt.Errorf("initial objects remain"))}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
