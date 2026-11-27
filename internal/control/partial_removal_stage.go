package control

import(
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type PartialRemovalStageInspection struct{
 Plan DetachedPlan `json:"plan"`
 Chains map[string]firewall.Observation `json:"chains"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func partialStatus(rows []StageEvidence,i int)string{
 if i<len(rows){return rows[i].Status}
 return ""
}

// InspectPartialRemovalStage is structural evidence, not a route proof.
// It never adopts unconfirmed creation, missing unattempted objects or
// deleted rules; retained coverage must hold for every corresponding
// parent, including the interval between new attach and old detach.
func InspectPartialRemovalStage(ctx context.Context,runner systemio.Runner,r Record)(out PartialRemovalStageInspection,err error){
 if runner==nil||r.PartialRemoval==nil||r.PartialRemoval.Reverse!=nil{return out,fmt.Errorf("partial removal stage required")}
 if e:=r.Validate();e!=nil{return out,e}
 if e:=ctx.Err();e!=nil{return out,e}
 v:=r.PartialRemoval
 del,e:=r.PartialRemovalDeletes();if e!=nil{return out,e}
 index:=0
 for _,f:=range []struct{family kernelrules.Family;old,keep,del []kernelrules.Rule;got *[]kernelrules.Rule}{
  {kernelrules.V4,r.Before.IPv4,r.After.IPv4,del.IPv4,&out.Plan.Ledger.IPv4},
  {kernelrules.V6,r.Before.IPv6,r.After.IPv6,del.IPv6,&out.Plan.Ledger.IPv6},
 }{
  raw,e:=runner.Run(ctx,"ip",string(f.family),"rule","show");if e!=nil{return out,e}
  got,e:=kernelrules.ParseReserved(f.family,raw);if e!=nil{return out,e};*f.got=got
  known,live:=map[kernelrules.Rule]bool{},map[kernelrules.Rule]bool{}
  for _,x:=range f.old{known[x]=true}
  for _,x:=range got{if !known[x]{return out,fmt.Errorf("foreign partial rule")};live[x]=true}
  for _,x:=range f.keep{if !live[x]{return out,fmt.Errorf("retained rule missing: %s",partialRuleName(x))}}
  for _,x:=range f.del{
   s:=partialStatus(v.Rules,index);index++
   if s==""&&!live[x]||s=="deleted"&&live[x]{return out,fmt.Errorf("partial rule differs from receipt: %s",partialRuleName(x))}
  }
 }
 all,e:=r.plannedChains();if e!=nil{return out,e}
 out.Chains=map[string]firewall.Observation{}
 d:=firewall.Driver{Runner:runner}
 for i,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),all...){
  o,e:=d.Inspect(ctx,c);if e!=nil{return out,e}
  out.Chains[c.Name]=o
  if r.Phase=="partial_prepare"&&i>=3{
   s:=partialStatus(r.Stages,i-3)
   switch s{
   case "created_complete":if !o.Complete||o.Attached{return out,fmt.Errorf("confirmed partial stage changed")}
   case "","started":if o.Exists{return out,fmt.Errorf("unconfirmed partial stage exists")}
   default:return out,fmt.Errorf("ambiguous partial stage requires operator review")
   }
  }else if r.Phase=="partial_cleanup"&&(i<3||i>=6){
   k:=i;if i>=6{k=i-3}
   s:=partialStatus(v.Removed,k)
   if o.Attached||s==""&&!o.Complete||s=="removed"&&o.Exists{return out,fmt.Errorf("partial cleanup receipt differs from object")}
  }else if !o.Complete{return out,fmt.Errorf("incomplete partial chain %s",c.Name)}
  if o.Exists{spec:=c;spec.Rules=c.Rules[:o.PrefixLength];out.Plan.Observed=append(out.Plan.Observed,spec)}
 }
 for i,c:=range r.Firewall.Before{
  old,next:=out.Chains[c.Name],out.Chains[r.Firewall.After.Final[i].Name]
  attach,detach:=partialStatus(v.Swap,2*i),partialStatus(v.Swap,2*i+1)
  if attach==""&&next.Attached||attach=="attached"&&!next.Attached||detach==""&&!old.Attached||detach=="detached"&&old.Attached{return out,fmt.Errorf("partial swap receipt differs from jump")}
  if !old.Attached&&!next.Attached{return out,fmt.Errorf("retained chain coverage missing")}
  // Exact contiguous prefix ahead of the native parent rules.
  // New filter first, removed-only guard second, old filter third;
  // both old and new contain identical retained policy. Mark parent
  // has no temporary guard and must similarly be new-before-old.
  pos:=1
  if next.Attached{if next.Position!=pos{return out,fmt.Errorf("new partial chain order changed")};pos++}
  if i<2{
   guard:=out.Chains[r.Firewall.After.Temporary[i].Name]
   start,release:=partialStatus(v.Guards,i),partialStatus(v.Released,i)
   if start==""&&guard.Attached||start=="attached"&&release==""&&!guard.Attached||release=="released"&&guard.Attached{return out,fmt.Errorf("partial guard receipt differs from jump")}
   if guard.Attached{if guard.Position!=pos{return out,fmt.Errorf("partial guard order changed")};pos++}
  }
  if old.Attached&&old.Position!=pos{return out,fmt.Errorf("prior partial chain order changed")}
 }
 return out,ctx.Err()
}
