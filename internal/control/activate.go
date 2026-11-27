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

func observeActivation(ctx context.Context,runner systemio.Runner,r Record)(forwardObservation,error){
 o:=forwardObservation{chains:map[string]firewall.Observation{}}
 if e:=r.Validate();e!=nil{return o,e}
 if r.Activation==nil{return o,fmt.Errorf("not an activation journal")}
 a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return o,e}
 b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return o,e}
 o.plan.Ledger.IPv4,e=knownSubset(kernelrules.V4,a,nil,nil);if e!=nil{return o,e}
 o.plan.Ledger.IPv6,e=knownSubset(kernelrules.V6,b,nil,r.After.IPv6);if e!=nil{return o,e}
 switch r.Phase{
 case "activate_prepare","activate_guard":if len(o.plan.Ledger.IPv6)!=0{return o,fmt.Errorf("idle ledger changed")}
 case "activate_rules":
 default:if !reflect.DeepEqual(o.plan.Ledger,r.After){return o,fmt.Errorf("activation ledger incomplete")}
 }
 all,e:=r.plannedChains();if e!=nil{return o,e}
 d:=firewall.Driver{Runner:runner}
 for i,c:=range all{
  v,e:=d.Inspect(ctx,c);if e!=nil{return o,e}
  o.chains[c.Name]=v
  if r.Phase=="activate_prepare"{
   confirmed:=i<len(r.Stages)&&r.Stages[i].Status=="created_complete"
   if confirmed{if !v.Complete||v.Attached{return o,fmt.Errorf("confirmed activation stage changed")}}else if v.Exists{return o,fmt.Errorf("unconfirmed activation stage exists")}
  }else if r.Phase=="activate_cleanup"&&i>=3{
   if v.Attached{return o,fmt.Errorf("activation cleanup chain attached")}
  }else if !v.Complete{return o,fmt.Errorf("activation chain missing or partial")}
  if v.Exists{spec:=c;spec.Rules=c.Rules[:v.PrefixLength];o.plan.Observed=append(o.plan.Observed,spec)}
 }
 for i,c:=range r.Firewall.After.Final{
  v:=o.chains[c.Name]
  if i==2{
   switch r.Phase{
   case "activate_prepare","activate_guard","activate_rules":if v.Attached{return o,fmt.Errorf("premature activation mark jump")}
   case "activate_attach":if v.Attached&&!v.First{return o,fmt.Errorf("activation mark jump misordered")}
   default:if !v.First{return o,fmt.Errorf("activation mark not first")}
   }
   continue
  }
  t:=o.chains[r.Firewall.After.Temporary[i].Name]
  switch r.Phase{
  case "activate_prepare":if v.Attached||t.Attached{return o,fmt.Errorf("premature activation jump")}
  case "activate_guard":
   if v.Attached||(t.Attached&&!t.First){return o,fmt.Errorf("unsafe activation guard order")}
   status:="not_started";if i<len(r.Activation.Guards){status=r.Activation.Guards[i].Status}
   if status=="attached"&&!t.Attached||status=="not_started"&&t.Attached{return o,fmt.Errorf("activation guard receipt mismatch")}
  case "activate_rules":if v.Attached||!t.First{return o,fmt.Errorf("activation rules require guards")}
  case "activate_attach":if !(!v.Attached&&t.First||v.First&&t.Position==2){return o,fmt.Errorf("unsafe activation attach order")}
  case "activate_verify","activate_persist":if !v.First||t.Position!=2{return o,fmt.Errorf("activation guarded policy incomplete")}
  case "activate_release":if !v.First||(t.Attached&&t.Position!=2){return o,fmt.Errorf("unsafe activation release")}
  case "activate_cleanup":if !v.First||t.Attached{return o,fmt.Errorf("unsafe activation cleanup")}
  default:return o,fmt.Errorf("unsupported activation phase")
  }
 }
 return o,nil
}
// Activate completes a clean-idle activation or resumes the immutable
// target under the shared lock. It cannot perform ordinary rollback.
func(c Controller) Activate(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool)(ForwardResult,error){
 return c.activate(ctx,runner,g,resume,"")
}

// ResumeActivationObserved compares the exact observed pending journal while
// holding the same control lock as the recovery. An empty digest cannot
// authorize an observed recovery.
func(c Controller) ResumeActivationObserved(ctx context.Context,runner systemio.Runner,g ForwardGate,digest string)(ForwardResult,error){
 if digest==""{return ForwardResult{},fmt.Errorf("observed journal fingerprint required")}
 return c.activate(ctx,runner,g,true,digest)
}

func(c Controller) activate(ctx context.Context,runner systemio.Runner,g ForwardGate,resume bool,digest string)(out ForwardResult,err error){
 if runner==nil||g==nil{return out,fmt.Errorf("activation adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 pending,e:=c.Journal.Load();if e!=nil{return out,errors.Join(ErrRecoveryRequired,e)}
 fail:=func(e error)(ForwardResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 var rec Record
 if resume{
  if digest!=""{
   if pending==nil{return fail(fmt.Errorf("observed journal disappeared"))}
   got,e:=RecordFingerprint(*pending);if e!=nil{return fail(e)}
   if got!=digest{return fail(fmt.Errorf("observed journal changed"))}
  }
  if pending==nil{return out,nil}
  rec=*pending
  if rec.Activation==nil{return fail(fmt.Errorf("not an activation journal"))}
  if rec.Phase=="activate_cancel"{return fail(fmt.Errorf("explicit initial cancellation required"))}
  if rec.InitialAbort!=nil{return fail(fmt.Errorf("guarded initial abort execution not enabled"))}
  if rec.Phase=="activate_prepare"{
   for _,v:=range rec.Stages{if v.Status!="created_complete"&&v.Status!="started"{return fail(fmt.Errorf("ambiguous or partial stage requires explicit recovery"))}}
  }
 }else{
  if pending!=nil{return out,ErrRecoveryRequired}
  rec,e=g.Prepare(ctx);if e!=nil{return out,e}
  if rec.Phase!="activate_prepare"||len(rec.Stages)!=0{return out,fmt.Errorf("invalid new activation proposal")}
 }
 check:=func()(forwardObservation,error){
  o,e:=observeActivation(ctx,runner,rec);if e!=nil{return o,e}
  return o,g.Audit(ctx,rec,o.plan)
 }
 phase:=func(p string)error{rec.Phase=p;return c.Journal.Save(rec)}
 d:=firewall.Driver{Runner:runner}
 if _,e=check();e!=nil{if resume{return fail(e)};return out,e}
 if !resume{
  if e=c.Journal.Save(rec);e!=nil{return out,e}
 }
 if rec.Phase=="activate_prepare"{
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
   if !created{return fail(fmt.Errorf("unconfirmed activation creation"))}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_guard");e!=nil{return fail(e)}
 }
 if rec.Phase=="activate_guard"{
  for i,v:=range rec.Firewall.After.Temporary{
   o,e:=check();if e!=nil{return fail(e)}
   if i<len(rec.Activation.Guards)&&rec.Activation.Guards[i].Status=="attached"{continue}
   if i==len(rec.Activation.Guards){
    rec.Activation.Guards=append(rec.Activation.Guards,StageEvidence{Name:v.Name,Status:"started"})
    if e=c.Journal.Save(rec);e!=nil{return fail(e)}
   }
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
   if _,e=check();e!=nil{return fail(e)}
   rec.Activation.Guards[i].Status="attached"
   if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_rules");e!=nil{return fail(e)}
 }
 if rec.Phase=="activate_rules"{
  o,e:=check();if e!=nil{return fail(e)}
  // Exact observed subset, not the original ledger; Reconcile rechecks
  // before each write, so foreign rules cannot be silently adopted.
  if e=kernelrules.Reconcile(ctx,runner,kernelrules.V6,o.plan.Ledger.IPv6,rec.After.IPv6);e!=nil{return fail(e)}
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_attach");e!=nil{return fail(e)}
 }
 if rec.Phase=="activate_attach"{
  for _,v:=range rec.Firewall.After.Final{
   o,e:=check();if e!=nil{return fail(e)}
   if !o.chains[v.Name].Attached{if e=d.AttachFirst(ctx,v);e!=nil{return fail(e)}}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_verify");e!=nil{return fail(e)}
 }
 if rec.Phase=="activate_verify"||rec.Phase=="activate_persist"{
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
  if e=phase("activate_persist");e!=nil{return fail(e)}
  if e=g.Persist(ctx,rec);e!=nil{return fail(e)}
  out.Committed=true
  if e=phase("activate_release");e!=nil{return fail(e)}
 }
 if rec.Phase=="activate_release"{
  out.Committed=true
  for _,v:=range rec.Firewall.After.Temporary{
   if _,e=check();e!=nil{return fail(e)}
   if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
   if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  }
  if _,e=check();e!=nil{return fail(e)}
  if e=phase("activate_cleanup");e!=nil{return fail(e)}
 }
 if rec.Phase!="activate_cleanup"{return fail(fmt.Errorf("unexpected activation completion phase"))}
 out.Committed=true
 for _,v:=range rec.Firewall.After.Temporary{
  if _,e=check();e!=nil{return fail(e)}
  if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
  if e=d.RemoveDetached(ctx,v);e!=nil{return fail(e)}
 }
 o,e:=check();if e!=nil{return fail(e)}
 if len(o.plan.Observed)!=3{return fail(fmt.Errorf("activation temporary objects remain"))}
 if e=g.Verify(ctx,rec);e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
