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

// ForwardGate binds a canonical immutable proposal to live native evidence.
// Audit receives only observed owned specs. Verify checks the desired
// coherent route; Persist must save the exact intended record, not rerank.
type ForwardGate interface{
 Prepare(context.Context)(Record,error)
 Audit(context.Context,Record,DetachedPlan)error
 Verify(context.Context,Record)error
 Persist(context.Context,Record)error
}
type ForwardResult struct{
 Committed bool `json:"committed"`
 Complete bool `json:"complete"`
}
type forwardObservation struct{
 plan DetachedPlan
 chains map[string]firewall.Observation
}
func observeForward(ctx context.Context,runner systemio.Runner,r Record)(forwardObservation,error){
 o:=forwardObservation{chains:map[string]firewall.Observation{}}
 if e:=r.Validate();e!=nil{return o,e}
 if r.Forward==nil{return o,fmt.Errorf("not a forward journal")}
 a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return o,e}
 b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return o,e}
 o.plan.Ledger.IPv4,e=knownSubset(kernelrules.V4,a,r.Before.IPv4,r.After.IPv4);if e!=nil{return o,e}
 o.plan.Ledger.IPv6,e=knownSubset(kernelrules.V6,b,r.Before.IPv6,r.After.IPv6);if e!=nil{return o,e}
 if !reflect.DeepEqual(r.Before.IPv4,r.After.IPv4)||!reflect.DeepEqual(o.plan.Ledger.IPv4,r.Before.IPv4){return o,fmt.Errorf("forward IPv4 ledger changed")}
 shared:=map[kernelrules.Rule]bool{};for _,v:=range r.After.IPv6{shared[v]=true}
 live:=map[kernelrules.Rule]bool{};for _,v:=range o.plan.Ledger.IPv6{live[v]=true}
 for _,v:=range r.Before.IPv6{if shared[v]&&!live[v]{return o,fmt.Errorf("shared IPv6 rule missing")}}
 if r.Phase=="forward_prepare"||r.Phase=="forward_guard"{if !reflect.DeepEqual(o.plan.Ledger,r.Before){return o,fmt.Errorf("prior ledger drift")}}
 if r.Phase!="forward_prepare"&&r.Phase!="forward_guard"&&r.Phase!="forward_rules"{if !reflect.DeepEqual(o.plan.Ledger,r.After){return o,fmt.Errorf("desired ledger incomplete")}}
 all,e:=r.plannedChains();if e!=nil{return o,e}
 d:=firewall.Driver{Runner:runner}
 for i,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),all...){
  v,e:=d.Inspect(ctx,c);if e!=nil{return o,e}
  o.chains[c.Name]=v
  old:=i<3
  stage:=i-3
  if r.Phase=="forward_prepare"&&!old{
   confirmed:=stage<len(r.Stages)&&r.Stages[stage].Status=="created_complete"
   if confirmed{if !v.Complete||v.Attached{return o,fmt.Errorf("staged chain drift")}}else if v.Exists{return o,fmt.Errorf("unconfirmed stage exists")}
  }else if r.Phase=="forward_cleanup"&&(old||stage>=3){
   if v.Attached{return o,fmt.Errorf("cleanup chain attached")}
  }else if !v.Complete{return o,fmt.Errorf("missing or partial chain %s",c.Name)}
  if v.Exists{spec:=c;spec.Rules=c.Rules[:v.PrefixLength];o.plan.Observed=append(o.plan.Observed,spec)}
 }
 for i,old:=range r.Firewall.Before{
  a,b:=o.chains[old.Name],o.chains[r.Firewall.After.Final[i].Name]
  if r.Phase=="forward_prepare"{if !a.First||b.Attached{return o,fmt.Errorf("unexpected initial jump")};continue}
  if i==2{
   switch r.Phase{
   case "forward_guard","forward_rules":if !a.First||b.Attached{return o,fmt.Errorf("prior mark drift")}
   case "forward_attach":if !(a.First&&!b.Attached||b.First&&(!a.Attached||a.Position==2)){return o,fmt.Errorf("unsafe mark order")}
   default:if a.Attached||!b.First{return o,fmt.Errorf("desired mark not first")}
   }
   continue
  }
  t:=o.chains[r.Firewall.After.Temporary[i].Name]
  switch r.Phase{
  case "forward_guard":
   if b.Attached||!(a.First&&!t.Attached||t.First&&a.Position==2){return o,fmt.Errorf("unexpected guard insertion state")}
   if r.Forward.GuardProtocol{
    status:="not_started";if i<len(r.Forward.Guards){status=r.Forward.Guards[i].Status}
    if status=="attached"&&!t.Attached{return o,fmt.Errorf("confirmed guard disappeared")}
    if status=="not_started"&&t.Attached{return o,fmt.Errorf("unexpected unrecorded guard jump")}
   }
  case "forward_rules":
   if !t.First||a.Position!=2||b.Attached{return o,fmt.Errorf("guarded prior order changed")}
  case "forward_attach":
   if !(t.First&&a.Position==2&&!b.Attached||b.First&&t.Position==2&&(!a.Attached||a.Position==3)){return o,fmt.Errorf("unsafe guarded attach order")}
  case "forward_verify","forward_persist":
   if !b.First||t.Position!=2||a.Attached{return o,fmt.Errorf("desired guarded order incomplete")}
  case "forward_release":
   if !b.First||a.Attached||(t.Attached&&t.Position!=2){return o,fmt.Errorf("unsafe release order")}
  case "forward_cleanup":
   if !b.First||a.Attached||t.Attached{return o,fmt.Errorf("unsafe cleanup order")}
  default:return o,fmt.Errorf("unsupported forward phase")
  }
 }
 return o,nil
}
func(c Controller) Forward(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool)(ForwardResult,error){
 return c.forward(ctx,runner,g,resume,nil)
}
func(c Controller) ResumeForwardObserved(ctx context.Context,runner systemio.Runner,g ForwardGate,digest string)(ForwardResult,error){
 return c.forward(ctx,runner,g,true,&digest)
}
func(c Controller) forward(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool,digest *string)(out ForwardResult,err error){
 if runner==nil||g==nil{return out,fmt.Errorf("forward adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 pending,e:=c.Journal.Load();if e!=nil{return out,errors.Join(ErrRecoveryRequired,e)}
 fail:=func(e error)(ForwardResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 var rec Record
 if resume{
  if e=checkObservedJournal(pending,digest);e!=nil{return fail(e)}
  if pending==nil{return out,nil}
  rec=*pending
  if rec.Forward==nil{return fail(fmt.Errorf("not a forward journal"))}
  if rec.Phase=="forward_guard"&&!rec.Forward.GuardProtocol{return fail(fmt.Errorf("legacy guard phase lacks receipts"))}
  if rec.Phase=="forward_prepare"{
   for _,v:=range rec.Stages{if v.Status!="created_complete"&&v.Status!="started"{return fail(fmt.Errorf("ambiguous or partial stage requires explicit recovery"))}}
  }
 }else{
  if pending!=nil{return out,ErrRecoveryRequired}
  rec,e=g.Prepare(ctx);if e!=nil{return out,e}
  if rec.Phase!="forward_prepare"||len(rec.Stages)!=0{return out,fmt.Errorf("invalid new forward proposal")}
 }
 check:=func()(forwardObservation,error){
  o,e:=observeForward(ctx,runner,rec);if e!=nil{return o,e}
  return o,g.Audit(ctx,rec,o.plan)
 }
 phase:=func(p string)error{rec.Phase=p;return c.Journal.Save(rec)}
 d:=firewall.Driver{Runner:runner}
 if _,e=check();e!=nil{if resume{return fail(e)};return out,e}
 if !resume{
  if e=c.Journal.Save(rec);e!=nil{return out,e}
 }
 if rec.Phase=="forward_prepare"{
  all,e:=rec.plannedChains();if e!=nil{return fail(e)}
  for i,v:=range all{
   if _,e=check();e!=nil{return fail(e)}
   if i<len(rec.Stages){
    if rec.Stages[i].Status=="created_complete"{continue}
    // A started but absent chain is safe to create anew. Matching
    // existing objects without creation confirmation are NEVER adopted.
    if rec.Stages[i].Status!="started"{return fail(fmt.Errorf("stage not eligible"))}
   }else{
    if e=rec.updateStage(v,"started");e!=nil{return fail(e)}
    if e=c.Journal.Save(rec);e!=nil{return fail(e)}
   }
   created,se:=d.StageTracked(ctx,v)
   status:="uncertain";if created{status="created_partial";if se==nil{status="created_complete"}}
   if e=rec.updateStage(v,status);e!=nil{return fail(e)}
   if e=c.Journal.Save(rec);e!=nil{return fail(e)}
   if se!=nil{return fail(se)}
   if !created{return fail(fmt.Errorf("unconfirmed forward creation"))}
  }
  if _,e=check();e!=nil{return fail(e)}
  // Existing preparation records can be upgraded only while all
  // guards are detached and the old ledger/first chains are intact.
  rec.Forward.GuardProtocol=true
  if e=phase("forward_guard");e!=nil{return fail(e)}
 }
 if rec.Phase=="forward_guard"{
  for i,v:=range rec.Firewall.After.Temporary{
   o,e:=check();if e!=nil{return fail(e)}
   if i<len(rec.Forward.Guards)&&rec.Forward.Guards[i].Status=="attached"{continue}
   if i==len(rec.Forward.Guards){
    rec.Forward.Guards=append(rec.Forward.Guards,StageEvidence{Name:v.Name,Status:"started"})
    if e=c.Journal.Save(rec);e!=nil{return fail(e)}
   }
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
   if _,e=check();e!=nil{return fail(e)}
   rec.Forward.Guards[i].Status="attached"
   if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("forward_rules");e!=nil{return fail(e)}
 }
 if rec.Phase=="forward_rules"{
  o,e:=check();if e!=nil{return fail(e)}
  // Exact observed subset, not the original ledger; Reconcile rechecks
  // before each write, so missing shared rules cannot be silently adopted.
  if e=kernelrules.Reconcile(ctx,runner,kernelrules.V6,o.plan.Ledger.IPv6,rec.After.IPv6);e!=nil{return fail(e)}
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("forward_attach");e!=nil{return fail(e)}
 }
 if rec.Phase=="forward_attach"{
  for i,v:=range rec.Firewall.After.Final{
   o,e:=check();if e!=nil{return fail(e)}
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
   if _,e=check();e!=nil{return fail(e)}
   if e=d.Detach(ctx,rec.Firewall.Before[i]);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("forward_verify");e!=nil{return fail(e)}
 }
 if rec.Phase=="forward_verify"||rec.Phase=="forward_persist"{
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
  if e=phase("forward_persist");e!=nil{return fail(e)}
  if e=g.Persist(ctx,rec);e!=nil{return fail(e)}
  out.Committed=true
  if e=phase("forward_release");e!=nil{return fail(e)}
 }
 if rec.Phase=="forward_release"{
  out.Committed=true
  for _,v:=range rec.Firewall.After.Temporary{
   if _,e=check();e!=nil{return fail(e)}
   if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
   if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("forward_cleanup");e!=nil{return fail(e)}
 }
 if rec.Phase!="forward_cleanup"{return fail(fmt.Errorf("unexpected forward completion phase"))}
 out.Committed=true
 for _,v:=range append(append([]firewall.Chain{},rec.Firewall.Before...),rec.Firewall.After.Temporary...){
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
  if e=d.RemoveDetached(ctx,v);e!=nil{return fail(e)}
 }
 if _,e=check();e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
