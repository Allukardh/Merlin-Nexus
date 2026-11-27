package control

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// InspectPartialReverseStage corroborates the ordered reverse receipts
// against the exact originating forward record. It is read-only and does
// not establish native intent, committed state or route proof by itself.
func InspectPartialReverseStage(ctx context.Context, runner systemio.Runner, origin Record, committedDigest string, plan PartialReversePlan, receipts []StageEvidence) (out PartialRemovalStageInspection, err error) {
 return inspectPartialReverseStage(ctx,runner,origin,committedDigest,plan,receipts,nil)
}

// InspectPendingPartialReverseStage binds observation to the initial
// rule set recorded at the durable reverse transition.
func InspectPendingPartialReverseStage(ctx context.Context,runner systemio.Runner,r Record)(PartialRemovalStageInspection,error){
 if e:=r.Validate();e!=nil{return PartialRemovalStageInspection{},e}
 origin,e:=r.PartialReverseOrigin();if e!=nil{return PartialRemovalStageInspection{},e}
 v:=r.PartialRemoval.Reverse
 return inspectPartialReverseStage(ctx,runner,origin,r.Identity.BeforeDigest,v.Plan,v.Receipts,&v.InitialLedger)
}

func inspectPartialReverseStage(ctx context.Context, runner systemio.Runner, origin Record, committedDigest string, plan PartialReversePlan, receipts []StageEvidence,initial *kernelrules.Ledger) (out PartialRemovalStageInspection, err error) {
 if runner==nil{return out,fmt.Errorf("partial reverse runner required")}
 if e:=ctx.Err();e!=nil{return out,e}
 if e:=ValidatePartialReverseReceipts(origin,committedDigest,plan,receipts);e!=nil{return out,e}
 statuses:=map[string]string{}
 for _,r:=range receipts{statuses[r.Name]=r.Status}
 status:=func(kind,name string)string{return statuses[kind+"/"+name]}
 // Before an attempted restoration, the original forward receipt still
 // constrains rule presence. A started reverse receipt can observe either
 // side, but a completed restoration must remain present.
 del,e:=origin.PartialRemovalDeletes();if e!=nil{return out,e}
 index:=0
 for _,f:=range []struct{family kernelrules.Family;old,keep,del []kernelrules.Rule;got *[]kernelrules.Rule}{
  {kernelrules.V4,origin.Before.IPv4,origin.After.IPv4,del.IPv4,&out.Plan.Ledger.IPv4},
  {kernelrules.V6,origin.Before.IPv6,origin.After.IPv6,del.IPv6,&out.Plan.Ledger.IPv6},
 }{
  raw,e:=runner.Run(ctx,"ip",string(f.family),"rule","show");if e!=nil{return out,e}
  got,e:=kernelrules.ParseReserved(f.family,raw);if e!=nil{return out,e};*f.got=got
  known,live:=map[kernelrules.Rule]bool{},map[kernelrules.Rule]bool{}
  for _,v:=range f.old{known[v]=true}
  for _,v:=range got{if !known[v]{return out,fmt.Errorf("foreign partial reverse rule")};live[v]=true}
  for _,v:=range f.keep{if !live[v]{return out,fmt.Errorf("retained partial reverse rule missing: %s",partialRuleName(v))}}
  for _,v:=range f.del{
   prior:=partialStatus(origin.PartialRemoval.Rules,index);index++
   reverse:=status("restore_rule",partialRuleName(v))
   // A reverse operation cannot delete a rule that was known present.
   if initial!=nil{
    initialRules:=initial.IPv4;if v.Family==kernelrules.V6{initialRules=initial.IPv6}
    present:=false;for _,x:=range initialRules{if x==v{present=true;break}}
    if (present||reverse=="complete")&&!live[v]||!present&&reverse==""&&live[v]{return out,fmt.Errorf("partial reverse rule differs from durable origin: %s",partialRuleName(v))}
   }else if (prior==""||reverse=="complete")&&!live[v]||prior=="deleted"&&reverse==""&&live[v]{
    return out,fmt.Errorf("partial reverse rule differs from receipt: %s",partialRuleName(v))
   }
  }
 }
 out.Chains=map[string]firewall.Observation{}
 d:=firewall.Driver{Runner:runner}
 all:=append(append(append([]firewall.Chain{},origin.Firewall.Before...),origin.Firewall.After.Final...),origin.Firewall.After.Temporary...)
 for i,c:=range all{
  o,e:=d.Inspect(ctx,c);if e!=nil{return out,e}
  out.Chains[c.Name]=o
  cleanup:=""
  if i>=3&&i<6{cleanup=status("remove_desired",c.Name)}
  if i>=6{cleanup=status("remove_guard",c.Name)}
  switch cleanup{
  case "":if !o.Complete{return out,fmt.Errorf("unattempted partial reverse chain incomplete: %s",c.Name)}
  case "started":if o.Attached{return out,fmt.Errorf("partial reverse cleanup chain attached: %s",c.Name)}
  case "complete":if o.Exists{return out,fmt.Errorf("removed partial reverse chain reappeared: %s",c.Name)}
  }
  if o.Exists{spec:=c;spec.Rules=c.Rules[:o.PrefixLength];out.Plan.Observed=append(out.Plan.Observed,spec)}
 }
 for i,c:=range origin.Firewall.Before{
  next:=origin.Firewall.After.Final[i]
  oldObs,newObs:=out.Chains[c.Name],out.Chains[next.Name]
  attach,detach:=status("attach_prior",c.Name),status("detach_desired",next.Name)
  if attach==""&&oldObs.Attached||attach=="complete"&&!oldObs.Attached||detach==""&&!newObs.Attached||detach=="complete"&&newObs.Attached{
   return out,fmt.Errorf("partial reverse swap differs from receipt")
  }
  if !oldObs.Attached&&!newObs.Attached{return out,fmt.Errorf("partial reverse retained chain coverage missing")}
  // AttachFirst puts the prior first; desired remains until detached.
  // Both exact filter specs are DROP/RETURN only and both temporary
  // guards remain behind them until the restored proof is recorded.
  pos:=1
  if oldObs.Attached{if oldObs.Position!=pos{return out,fmt.Errorf("partial reverse prior chain order changed")};pos++}
  if newObs.Attached{if newObs.Position!=pos{return out,fmt.Errorf("partial reverse desired chain order changed")};pos++}
  if i<2{
   guard:=origin.Firewall.After.Temporary[i]
   o:=out.Chains[guard.Name];release:=status("release_guard",guard.Name)
   if release==""&&!o.Attached||release=="complete"&&o.Attached{return out,fmt.Errorf("partial reverse guard differs from receipt")}
   if o.Attached&&o.Position!=pos{return out,fmt.Errorf("partial reverse guard order changed")}
  }
 }
 return out,ctx.Err()
}
