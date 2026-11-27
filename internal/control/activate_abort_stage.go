package control

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// InspectPendingInitialAbortStage is structural evidence only. The explicit
// controller must also call its typed audit gate. Caller must independently decode the
// original typed record and prove fresh zero intent, state and all hosts.
func InspectPendingInitialAbortStage(ctx context.Context,runner systemio.Runner,r Record)(out InitialAbortStageInspection,err error){
 if runner==nil||r.InitialAbort==nil||!IsInitialAbortPhase(r.Phase){return out,fmt.Errorf("pending initial abort required")}
 if e:=r.Validate();e!=nil{return out,e}
 if e:=ctx.Err();e!=nil{return out,e}
 ev:=r.InitialAbort
 raw4,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return out,e}
 raw6,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return out,e}
 out.Plan.Ledger.IPv4,e=knownSubset(kernelrules.V4,raw4,nil,nil);if e!=nil{return out,e}
 out.Plan.Ledger.IPv6,e=knownSubset(kernelrules.V6,raw6,ev.InitialLedger.IPv6,nil);if e!=nil{return out,e}
 switch r.Phase{
 case "activate_abort_detach":if !reflect.DeepEqual(out.Plan.Ledger,ev.InitialLedger){return out,fmt.Errorf("initial abort ledger changed before detach")}
 case "activate_abort_rules":
 default:if len(out.Plan.Ledger.IPv6)!=0{return out,fmt.Errorf("initial abort ledger not empty")}
 }
 all,e:=r.plannedChains();if e!=nil{return out,e}
 out.Chains=map[string]firewall.Observation{}
 d:=firewall.Driver{Runner:runner}
 for i,c:=range all{
  v,e:=d.Inspect(ctx,c);if e!=nil{return out,e}
  out.Chains[c.Name]=v
  if r.Phase=="activate_abort_cleanup"{
   if v.Attached{return out,fmt.Errorf("initial abort cleanup object attached")}
   if i<len(ev.Removed){
    if ev.Removed[i].Status=="removed"&&v.Exists{return out,fmt.Errorf("removed initial abort object reappeared")}
    // A started cleanup may be an exact detached shrinking prefix or absent.
   }else if !v.Complete{return out,fmt.Errorf("unattempted initial abort cleanup object changed")}
  }else if !v.Complete{return out,fmt.Errorf("initial abort object missing or partial")}
  if v.Exists{spec:=c;spec.Rules=c.Rules[:v.PrefixLength];out.Plan.Observed=append(out.Plan.Observed,spec)}
 }
 for i,c:=range r.Firewall.After.Final{
  v:=out.Chains[c.Name]
  if r.Phase=="activate_abort_detach"{
   if i>=len(ev.InitialAttached)&&v.Attached{return out,fmt.Errorf("unexpected final attachment during abort")}
   if i<len(ev.InitialAttached){
    if i>=len(ev.Detached)&&!v.Attached{return out,fmt.Errorf("unattempted final attachment disappeared")}
    if i<len(ev.Detached)&&ev.Detached[i].Status=="detached"&&v.Attached{return out,fmt.Errorf("detached final attachment reappeared")}
   }
   if v.Attached&&!v.First{return out,fmt.Errorf("initial abort final order changed")}
  }else if v.Attached{return out,fmt.Errorf("initial abort final jump remains")}
 }
 for i,c:=range r.Firewall.After.Temporary{
  v:=out.Chains[c.Name]
  if r.Phase=="activate_abort_cleanup"{continue}
  if r.Phase=="activate_abort_release"{
   if i>=len(ev.Released)&&!v.Attached{return out,fmt.Errorf("unattempted initial abort guard disappeared")}
   if i<len(ev.Released)&&ev.Released[i].Status=="released"&&v.Attached{return out,fmt.Errorf("released guard reappeared")}
   if v.Attached&&!v.First{return out,fmt.Errorf("initial abort guard order changed")}
   continue
  }
  final:=out.Chains[r.Firewall.After.Final[i].Name]
  if !v.Attached||final.Attached&&v.Position!=2||!final.Attached&&!v.First{return out,fmt.Errorf("initial abort requires intact guards")}
 }
 return out,ctx.Err()
}
