package control

import (
 "fmt"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// validateGuardedRepair requires every staged object still complete and
// both temporary guards in safe order. The observed rules must contain
// every rule present before repair and be a subset of committed rules.
// In attach/verify phases the rule ledger must already be complete.
func validateGuardedRepair(rec Record,s RepairSpec,a repairObservation)error{
 for _,v:=range []struct{before,live,want []kernelrules.Rule}{{rec.Before.IPv4,a.Ledger.IPv4,s.Ledger.IPv4},{rec.Before.IPv6,a.Ledger.IPv6,s.Ledger.IPv6}}{
  live:=map[kernelrules.Rule]bool{};for _,r:=range v.live{live[r]=true}
  for _,r:=range v.before{if !live[r]{return fmt.Errorf("pre-repair rule disappeared")}}
  if rec.Phase!="repair_rules"&&len(v.live)!=len(v.want){return fmt.Errorf("rule ledger regressed after repair")}
 }
 for i,f:=range s.Final{
  o:=a.Chains[f.Name]
  if !o.Complete{return fmt.Errorf("missing or partial final chain %s",f.Name)}
  if rec.Repair!=nil{
   initial:=initiallyAttached(rec,f.Name)
   if initial&&!o.Attached{return fmt.Errorf("initial final jump disappeared")}
   if rec.Phase=="repair_rules"&&initial!=o.Attached{return fmt.Errorf("unexpected final jump during rule repair")}
  }
  if i==2{
   if o.Attached&&!o.First{return fmt.Errorf("mark chain reordered")}
   if rec.Phase=="repair_verify"&&!o.First{return fmt.Errorf("mark chain disappeared after attach")}
   continue
  }
  t:=a.Chains[s.Temporary[i].Name]
  if !t.Complete||!t.Attached{return fmt.Errorf("temporary guard missing")}
  if o.Attached{
   if o.Position<1||t.Position<1||o.Position+t.Position!=3||o.Position==t.Position{return fmt.Errorf("unsafe guard ordering")}
  }else if !t.First{return fmt.Errorf("temporary guard not first")}
  if rec.Phase=="repair_verify"&&!o.Attached{return fmt.Errorf("final chain disappeared after attach")}
  if rec.Phase=="repair_rules"&&o.Attached&&o.First{return fmt.Errorf("final chain activated before rule repair completed")}
 }
 return nil
}
