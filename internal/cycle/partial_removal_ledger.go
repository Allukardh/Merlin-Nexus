package cycle

import(
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// PartialRemovalLedgerEvidence classifies an intermediate rule set, never
// establishes chain ownership or a durable attempt. Unlike a generic
// old/new subset, all retained rules are mandatory at every boundary.
type PartialRemovalLedgerEvidence struct{
 Remaining kernelrules.Ledger `json:"remaining_removals"`
 Missing kernelrules.Ledger `json:"absent_removals"`
 BeforeExact bool `json:"before_exact"`
 AfterExact bool `json:"after_exact"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func InspectPartialRemovalLedger(q PartialRemovalPlan,live kernelrules.Ledger)(PartialRemovalLedgerEvidence,error){
 var out PartialRemovalLedgerEvidence
 if e:=validatePartialRemovalPlan(q);e!=nil{return out,e}
 if e:=live.Validate();e!=nil{return out,e}
 inspect:=func(old,keep,del,got []kernelrules.Rule)(remaining,missing []kernelrules.Rule,err error){
  known,seen:=map[kernelrules.Rule]bool{},map[kernelrules.Rule]bool{}
  for _,v:=range old{known[v]=true}
  last:=0
  for _,v:=range got{if !known[v]||v.Priority<=last{return nil,nil,fmt.Errorf("foreign or noncanonical partial removal rule")};seen[v]=true;last=v.Priority}
  for _,v:=range keep{if !seen[v]{return nil,nil,fmt.Errorf("retained rule missing at %s/%d",v.Family,v.Priority)}}
  for _,v:=range del{if seen[v]{remaining=append(remaining,v)}else{missing=append(missing,v)}}
  return remaining,missing,nil
 }
 var e error
 out.Remaining.IPv4,out.Missing.IPv4,e=inspect(q.Before.Kernel.Ledger.IPv4,q.After.Kernel.Ledger.IPv4,q.Delete.IPv4,live.IPv4);if e!=nil{return PartialRemovalLedgerEvidence{},e}
 out.Remaining.IPv6,out.Missing.IPv6,e=inspect(q.Before.Kernel.Ledger.IPv6,q.After.Kernel.Ledger.IPv6,q.Delete.IPv6,live.IPv6);if e!=nil{return PartialRemovalLedgerEvidence{},e}
 out.BeforeExact=len(out.Missing.IPv4)+len(out.Missing.IPv6)==0
 out.AfterExact=len(out.Remaining.IPv4)+len(out.Remaining.IPv6)==0
 return out,nil
}
