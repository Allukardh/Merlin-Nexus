package control

import(
 "context"
 "errors"
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type RetirementRollbackGate interface{
 Audit(context.Context,Record,DetachedPlan)error
 VerifyPrior(context.Context,Record)error
}
type RetirementRollbackResult struct{
 Restored bool `json:"restored"`
 Complete bool `json:"complete"`
}
// RollbackRetirement restores only a still-committed prior policy.
// It does not reverse the operator's native zero selection. A later
// cycle must reconcile it again. No rollback after idle persistence.
func(c Controller)RollbackRetirement(ctx context.Context,runner systemio.Runner,g RetirementRollbackGate)(RetirementRollbackResult,error){
 return c.rollbackRetirement(ctx,runner,g,nil,false)
}
func(c Controller)RollbackRetirementObserved(ctx context.Context,runner systemio.Runner,g RetirementRollbackGate,digest string)(RetirementRollbackResult,error){
 return c.rollbackRetirement(ctx,runner,g,&digest,false)
}
func(c Controller)RollbackExpandedRetirementObserved(ctx context.Context,runner systemio.Runner,g RetirementRollbackGate,digest string)(RetirementRollbackResult,error){
 return c.rollbackRetirement(ctx,runner,g,&digest,true)
}
func(c Controller)rollbackRetirement(ctx context.Context,runner systemio.Runner,g RetirementRollbackGate,digest *string,expanded bool)(out RetirementRollbackResult,err error){
 if runner==nil||g==nil{return out,fmt.Errorf("retirement rollback adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(RetirementRollbackResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 j,e:=c.Journal.Load();if e!=nil{return fail(e)}
 if e=checkObservedJournal(j,digest);e!=nil{return fail(e)}
 if j==nil{return out,nil}
 r:=*j
 if r.Retirement==nil{return fail(fmt.Errorf("not retirement journal"))}
 if r.RetirementMode==RetirementForwardOnly{return fail(fmt.Errorf("forward-only retirement cannot roll back"))}
 if expanded!=(r.RetirementMode==RetirementRestorable){return fail(fmt.Errorf("expanded retirement rollback mode mismatch"))}
 switch r.Phase{
 case "retire_rules","retire_detach","retire_verify","retire_rollback","retire_rollback_release","retire_rollback_cleanup":
 default:return fail(fmt.Errorf("retirement rollback phase not eligible"))
 }
 observe:=func(v Record)(forwardObservation,error){
  if expanded{x,e:=InspectExpandedRetirementStage(ctx,runner,v);return forwardObservation{plan:x.Plan,chains:x.Chains},e}
  return observeRetirement(ctx,runner,v)
 }
 check:=func()(forwardObservation,error){o,e:=observe(r);if e!=nil{return o,e};return o,g.Audit(ctx,r,o.plan)}
 phase:=func(p string)error{r.Phase=p;return c.Journal.Save(r)}
 if _,e=check();e!=nil{return fail(e)}
 if r.Phase=="retire_rules"||r.Phase=="retire_detach"||r.Phase=="retire_verify"{
  if e=phase("retire_rollback");e!=nil{return fail(e)}
 }
 d:=firewall.Driver{Runner:runner}
 if r.Phase=="retire_rollback"{
  for _,f:=range []kernelrules.Family{kernelrules.V4,kernelrules.V6}{
   o,e:=check();if e!=nil{return fail(e)}
   live,want:=o.plan.Ledger.IPv4,r.Before.IPv4
   if f==kernelrules.V6{live,want=o.plan.Ledger.IPv6,r.Before.IPv6}
   if expanded{
    for _,v:=range want{
     found:=false;for _,u:=range live{if u==v{found=true;break}}
     if found{continue}
     next:=append(append([]kernelrules.Rule(nil),live...),v)
     sort.Slice(next,func(i,j int)bool{return next[i].Priority<next[j].Priority})
     if e=kernelrules.Reconcile(ctx,runner,f,live,next);e!=nil{return fail(e)}
     o,e=check();if e!=nil{return fail(e)}
     live=o.plan.Ledger.IPv4;if f==kernelrules.V6{live=o.plan.Ledger.IPv6}
     if !reflect.DeepEqual(live,next){return fail(fmt.Errorf("retirement ledger changed between restorations"))}
    }
   }else if e=kernelrules.Reconcile(ctx,runner,f,live,want);e!=nil{return fail(e)}
  }
  for _,v:=range r.Firewall.Before{
   o,e:=check();if e!=nil{return fail(e)}
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
  }
  // Verify the candidate coherent prior state before recording release.
  if _,e=check();e!=nil{return fail(e)}
  candidate:=r;candidate.Phase="retire_rollback_release"
  o,e:=observe(candidate);if e!=nil{return fail(e)}
  if e=g.Audit(ctx,candidate,o.plan);e!=nil{return fail(e)}
  if e=g.VerifyPrior(ctx,candidate);e!=nil{return fail(e)}
  if expanded{if _,e=check();e!=nil{return fail(e)}}
  if e=phase(candidate.Phase);e!=nil{return fail(e)}
 }
 if r.Phase=="retire_rollback_release"{
  for _,v:=range r.Firewall.After.Temporary{
   if _,e=check();e!=nil{return fail(e)}
   if e=g.VerifyPrior(ctx,r);e!=nil{return fail(e)}
   if expanded{if _,e=check();e!=nil{return fail(e)}}
   out.Restored=true
   if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("retire_rollback_cleanup");e!=nil{return fail(e)}
 }
 if r.Phase!="retire_rollback_cleanup"{return fail(fmt.Errorf("unexpected retirement rollback phase"))}
 for _,v:=range r.Firewall.After.Temporary{
  if _,e=check();e!=nil{return fail(e)}
  if e=g.VerifyPrior(ctx,r);e!=nil{return fail(e)}
  if expanded{if _,e=check();e!=nil{return fail(e)}}
  out.Restored=true
  if e=d.RemoveDetached(ctx,v);e!=nil{return fail(e)}
 }
 o,e:=check();if e!=nil{return fail(e)}
 if len(o.plan.Observed)!=3{return fail(fmt.Errorf("rollback temporary objects remain"))}
 if e=g.VerifyPrior(ctx,r);e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Restored=true;out.Complete=true
 return out,nil
}
