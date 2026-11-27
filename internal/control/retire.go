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
func observeRetirement(ctx context.Context,runner systemio.Runner,r Record)(forwardObservation,error){
 // The existing writer always takes this narrow path.
 if r.RetirementMode!=""{return forwardObservation{},fmt.Errorf("expanded retirement execution not enabled")}
 return observeRetirementShape(ctx,runner,r)
}

// InspectExpandedRetirementStage is a read-only structural inspection.
// Caller must independently decode the canonical typed record, serialize
// with Nexus writers and validate native intent, committed side and LAN.
// It does not authorize the existing or any future executor.
type RetirementStageInspection struct {
 Plan DetachedPlan `json:"plan"`
 Chains map[string]firewall.Observation `json:"chains"`
}
func InspectExpandedRetirementStage(ctx context.Context,runner systemio.Runner,r Record)(RetirementStageInspection,error){
 if r.RetirementMode==""{return RetirementStageInspection{},fmt.Errorf("explicit retirement mode required")}
 if r.Phase=="retire_prepare"{
  for _,s:=range r.Stages{if s.Status!="started"&&s.Status!="created_complete"{return RetirementStageInspection{},fmt.Errorf("ambiguous retirement stage")}}
 }
 o,e:=observeRetirementShape(ctx,runner,r)
 if e!=nil{return RetirementStageInspection{},e}
 return RetirementStageInspection{Plan:o.plan,Chains:o.chains},nil
}

func observeRetirementShape(ctx context.Context,runner systemio.Runner,r Record)(forwardObservation,error){
 o:=forwardObservation{chains:map[string]firewall.Observation{}}
 if runner==nil{return o,fmt.Errorf("missing retirement runner")}
 if e:=r.Validate();e!=nil{return o,e}
 if r.Retirement==nil{return o,fmt.Errorf("not retirement journal")}
 if e:=ctx.Err();e!=nil{return o,e}
 a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return o,e}
 b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return o,e}
 o.plan.Ledger.IPv4,e=knownSubset(kernelrules.V4,a,r.Before.IPv4,nil);if e!=nil{return o,e}
 o.plan.Ledger.IPv6,e=knownSubset(kernelrules.V6,b,r.Before.IPv6,nil);if e!=nil{return o,e}
 switch r.Phase{
 case "retire_prepare","retire_guard":if !reflect.DeepEqual(o.plan.Ledger,r.Before){return o,fmt.Errorf("prior retirement ledger changed")}
 case "retire_rules","retire_rollback":
 case "retire_rollback_release","retire_rollback_cleanup":if !reflect.DeepEqual(o.plan.Ledger,r.Before){return o,fmt.Errorf("restored retirement ledger incomplete")}
 default:if len(o.plan.Ledger.IPv4)+len(o.plan.Ledger.IPv6)!=0{return o,fmt.Errorf("retirement ledger not empty")}
 }
 d:=firewall.Driver{Runner:runner}
 for i,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){
  v,e:=d.Inspect(ctx,c);if e!=nil{return o,e}
  o.chains[c.Name]=v
  if r.Phase=="retire_cleanup"||(r.Phase=="retire_rollback_cleanup"&&i>=3){if v.Attached{return o,fmt.Errorf("retirement cleanup chain attached")}}else if r.Phase=="retire_prepare"&&i>=3{
   j:=i-3
   if j<len(r.Stages)&&r.Stages[j].Status=="created_complete"{if !v.Complete||v.Attached{return o,fmt.Errorf("confirmed retirement stage changed")}}else if v.Exists{return o,fmt.Errorf("unconfirmed retirement stage exists")}
  }else if !v.Complete{return o,fmt.Errorf("retirement chain missing or partial")}
  if v.Exists{spec:=c;spec.Rules=c.Rules[:v.PrefixLength];o.plan.Observed=append(o.plan.Observed,spec)}
 }
 for i,c:=range r.Firewall.Before{
  a:=o.chains[c.Name]
  if i==2{
   switch r.Phase{
   case "retire_prepare","retire_guard","retire_rules":if !a.First{return o,fmt.Errorf("prior mark jump changed")}
   case "retire_detach","retire_rollback":if a.Attached&&!a.First{return o,fmt.Errorf("prior mark order changed")}
   case "retire_rollback_release","retire_rollback_cleanup":if !a.First{return o,fmt.Errorf("restored mark not first")}
   default:if a.Attached{return o,fmt.Errorf("retired mark attached")}
   }
   continue
  }
  t:=o.chains[r.Firewall.After.Temporary[i].Name]
  switch r.Phase{
  case "retire_prepare":if !a.First||t.Attached{return o,fmt.Errorf("initial retirement jump changed")}
  case "retire_guard":
   if !(a.First&&!t.Attached||t.First&&a.Position==2){return o,fmt.Errorf("unsafe retirement guard order")}
   status:="not_started";if i<len(r.Retirement.Guards){status=r.Retirement.Guards[i].Status}
   if status=="attached"&&!t.Attached||status=="not_started"&&t.Attached{return o,fmt.Errorf("retirement guard receipt mismatch")}
  case "retire_rules":if !t.First||a.Position!=2{return o,fmt.Errorf("retirement rules require intact guards and old jumps")}
  case "retire_detach":if !t.First||(a.Attached&&a.Position!=2){return o,fmt.Errorf("unsafe retirement detach")}
  case "retire_verify","retire_persist":if a.Attached||!t.First{return o,fmt.Errorf("retirement verification requires guards")}
  case "retire_release":if a.Attached||(t.Attached&&!t.First){return o,fmt.Errorf("unsafe retirement release")}
  case "retire_cleanup":if a.Attached||t.Attached{return o,fmt.Errorf("unsafe retirement cleanup")}
  case "retire_rollback":if !(t.First&&(!a.Attached||a.Position==2)||a.First&&t.Position==2){return o,fmt.Errorf("unsafe retirement rollback order")}
  case "retire_rollback_release":if !(t.First&&a.Position==2||a.First&&(!t.Attached||t.Position==2)){return o,fmt.Errorf("restored filter order incomplete")}
  case "retire_rollback_cleanup":if !a.First||t.Attached{return o,fmt.Errorf("unsafe retirement rollback cleanup")}
  }
 }
 return o,nil
}
// Retire converges to explicit idle, never performs ordinary rollback.
// A failure leaves durable evidence and may retain temporary protection.
// Rollback is a separate entry; no native Director writes.
func(c Controller)Retire(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool)(ForwardResult,error){
 return c.retire(ctx,runner,g,resume,nil,false)
}
func(c Controller)ResumeRetirementObserved(ctx context.Context,runner systemio.Runner,g ForwardGate,digest string)(ForwardResult,error){
 return c.retire(ctx,runner,g,true,&digest,false)
}
// ExpandedRetirementGate adds a coherent prior route proof at the guarded
// cutover boundary. The explicit entries are internal; legacy calls never
// consume an expanded record.
type ExpandedRetirementGate interface{
 ForwardGate
 VerifyCutover(context.Context,Record)error
}
func(c Controller)RetireExpanded(ctx context.Context,runner systemio.Runner,g ExpandedRetirementGate)(ForwardResult,error){
 return c.retire(ctx,runner,g,false,nil,true)
}
func(c Controller)ResumeExpandedRetirementObserved(ctx context.Context,runner systemio.Runner,g ExpandedRetirementGate,digest string)(ForwardResult,error){
 return c.retire(ctx,runner,g,true,&digest,true)
}
func(c Controller)retire(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool,digest *string,expanded bool)(out ForwardResult,err error){
 if runner==nil||g==nil{return out,fmt.Errorf("retirement adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(ForwardResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 j,e:=c.Journal.Load();if e!=nil{return fail(e)}
 var r Record
 if resume{
  if e=checkObservedJournal(j,digest);e!=nil{return fail(e)}
  if j==nil{return out,nil};r=*j
  if r.Retirement==nil{return fail(fmt.Errorf("not retirement journal"))}
  if r.Phase=="retire_rollback"||r.Phase=="retire_rollback_release"||r.Phase=="retire_rollback_cleanup"{return fail(fmt.Errorf("retirement rollback requires dedicated entry"))}
 }else{
  if j!=nil{return fail(ErrRecoveryRequired)}
  r,e=g.Prepare(ctx);if e!=nil{return out,e}
  if r.Phase!="retire_prepare"||len(r.Stages)!=0{return out,fmt.Errorf("invalid retirement proposal")}
 }
 if expanded!=(r.RetirementMode!=""){return fail(fmt.Errorf("retirement execution mode mismatch; expanded retirement execution not enabled through legacy entry"))}
 observe:=func(v Record)(forwardObservation,error){
  if expanded{
   x,e:=InspectExpandedRetirementStage(ctx,runner,v)
   return forwardObservation{plan:x.Plan,chains:x.Chains},e
  }
  return observeRetirement(ctx,runner,v)
 }
 check:=func()(forwardObservation,error){o,e:=observe(r);if e!=nil{return o,e};return o,g.Audit(ctx,r,o.plan)}
 cutover:=func()error{
  if !expanded{return nil}
  if e:=g.(ExpandedRetirementGate).VerifyCutover(ctx,r);e!=nil{return e}
  _,e:=check();return e
 }
 phase:=func(p string)error{r.Phase=p;return c.Journal.Save(r)}
 d:=firewall.Driver{Runner:runner}
 if _,e=check();e!=nil{if resume{return fail(e)};return out,e}
 if expanded&&(r.Phase=="retire_prepare"||r.Phase=="retire_guard"){if e=cutover();e!=nil{if resume{return fail(e)};return out,e}}
 if !resume{if e=c.Journal.Save(r);e!=nil{return out,e}}
 if r.Phase=="retire_prepare"{
  for i,v:=range r.Firewall.After.Temporary{
   if _,e=check();e!=nil{return fail(e)}
   if i<len(r.Stages){
    if r.Stages[i].Status=="created_complete"{continue}
    if r.Stages[i].Status!="started"{return fail(fmt.Errorf("ambiguous retirement creation"))}
   }else{
    if e=r.updateStage(v,"started");e!=nil{return fail(e)}
    if e=c.Journal.Save(r);e!=nil{return fail(e)}
   }
   created,se:=d.StageTracked(ctx,v)
   status:="uncertain";if created{status="created_partial";if se==nil{status="created_complete"}}
   if e=r.updateStage(v,status);e!=nil{return fail(e)}
   if e=c.Journal.Save(r);e!=nil{return fail(e)}
   if se!=nil{return fail(se)};if !created{return fail(fmt.Errorf("unconfirmed retirement creation"))}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("retire_guard");e!=nil{return fail(e)}
 }
 if r.Phase=="retire_guard"{
  for i,v:=range r.Firewall.After.Temporary{
   o,e:=check();if e!=nil{return fail(e)}
   if i<len(r.Retirement.Guards)&&r.Retirement.Guards[i].Status=="attached"{continue}
   if i==len(r.Retirement.Guards){
    r.Retirement.Guards=append(r.Retirement.Guards,StageEvidence{Name:v.Name,Status:"started"})
    if e=c.Journal.Save(r);e!=nil{return fail(e)}
   }
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
   if _,e=check();e!=nil{return fail(e)}
   r.Retirement.Guards[i].Status="attached"
   if e=c.Journal.Save(r);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=cutover();e!=nil{return fail(e)}
  if e=phase("retire_rules");e!=nil{return fail(e)}
 }
 if r.Phase=="retire_rules"{
  if expanded{
   o,e:=check();if e!=nil{return fail(e)}
   if reflect.DeepEqual(o.plan.Ledger,r.Before){if e=cutover();e!=nil{return fail(e)}}
  }
  for _,f:=range []kernelrules.Family{kernelrules.V4,kernelrules.V6}{
   o,e:=check();if e!=nil{return fail(e)}
   live:=o.plan.Ledger.IPv4;if f==kernelrules.V6{live=o.plan.Ledger.IPv6}
   if expanded{
    // Re-audit the entire protected scope before each individual deletion.
    for len(live)>0{
     want:=append([]kernelrules.Rule(nil),live[1:]...)
     if e=kernelrules.Reconcile(ctx,runner,f,live,want);e!=nil{return fail(e)}
     o,e=check();if e!=nil{return fail(e)}
     live=o.plan.Ledger.IPv4;if f==kernelrules.V6{live=o.plan.Ledger.IPv6}
     if !reflect.DeepEqual(live,want){return fail(fmt.Errorf("retirement ledger changed between deletions"))}
    }
   }else if e=kernelrules.Reconcile(ctx,runner,f,live,nil);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("retire_detach");e!=nil{return fail(e)}
 }
 if r.Phase=="retire_detach"{
  for _,v:=range r.Firewall.Before{
   if _,e=check();e!=nil{return fail(e)}
   if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("retire_verify");e!=nil{return fail(e)}
 }
 if r.Phase=="retire_verify"||r.Phase=="retire_persist"{
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,r);e!=nil{return fail(e)}
  if expanded{if _,e=check();e!=nil{return fail(e)}}
  if e=phase("retire_persist");e!=nil{return fail(e)}
  if e=g.Persist(ctx,r);e!=nil{return fail(e)}
  out.Committed=true
  if e=phase("retire_release");e!=nil{return fail(e)}
 }
 if r.Phase=="retire_release"{
  out.Committed=true
  for _,v:=range r.Firewall.After.Temporary{
   if _,e=check();e!=nil{return fail(e)}
   if e=g.Verify(ctx,r);e!=nil{return fail(e)}
   if expanded{if _,e=check();e!=nil{return fail(e)}}
   if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("retire_cleanup");e!=nil{return fail(e)}
 }
 if r.Phase!="retire_cleanup"{return fail(fmt.Errorf("unexpected retirement phase"))}
 out.Committed=true
 for _,v:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,r);e!=nil{return fail(e)}
  if expanded{if _,e=check();e!=nil{return fail(e)}}
  if e=d.RemoveDetached(ctx,v);e!=nil{return fail(e)}
 }
 o,e:=check();if e!=nil{return fail(e)}
 if len(o.plan.Observed)!=0{return fail(fmt.Errorf("retirement objects remain"))}
 if expanded{if e=g.Verify(ctx,r);e!=nil{return fail(e)};if _,e=check();e!=nil{return fail(e)}}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
