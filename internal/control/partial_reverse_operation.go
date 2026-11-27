package control

import (
 "fmt"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// PartialReverseOperation describes the exact next started operation.
// It does not authorize a write. The caller must independently audit
// the saved journal, native scope, committed state and fresh live stage.
type PartialReverseOperation struct {
 Step PartialReverseStep
 Rule *kernelrules.Rule
 RuleBefore []kernelrules.Rule
 RuleAfter []kernelrules.Rule
 Chain *firewall.Chain
 AlreadyApplied bool
 RequiresRestoredProof bool
}

// BindPartialReverseOperation binds only the last durable started receipt
// to its canonical target, using a freshly inspected pending reverse stage.
// Restoration adds at most one missing rule, preserving every other rule.
// A proof step is never classified as already applied by structural shape.
func BindPartialReverseOperation(r Record,stage PartialRemovalStageInspection)(out PartialReverseOperation,err error){
 if e:=r.Validate();e!=nil{return out,e}
 if r.PartialRemoval==nil||r.PartialRemoval.Reverse==nil||stage.ApplyEnabled{return out,fmt.Errorf("pending partial reverse observation required")}
 v:=r.PartialRemoval.Reverse
 n:=len(v.Receipts)
 if n==0||v.Receipts[n-1].Status!="started"{return out,fmt.Errorf("durable started reverse receipt required")}
 step:=v.Plan.Steps[n-1];out.Step=step
 switch step.Kind{
 case "restore_rule":
  del,e:=r.PartialRemovalDeletes();if e!=nil{return out,e}
  for _,rule:=range append(append([]kernelrules.Rule(nil),del.IPv4...),del.IPv6...){
   if partialRuleName(rule)!=step.Name{continue}
   live:=stage.Plan.Ledger.IPv4
   if rule.Family==kernelrules.V6{live=stage.Plan.Ledger.IPv6}
   out.Rule=&rule
   out.RuleBefore=append([]kernelrules.Rule(nil),live...)
   out.RuleAfter=append([]kernelrules.Rule(nil),live...)
   for _,x:=range live{
    if x==rule{out.AlreadyApplied=true;break}
    if x.Priority==rule.Priority{return PartialReverseOperation{},fmt.Errorf("reverse rule priority collision")}
   }
   if !out.AlreadyApplied{
    out.RuleAfter=append(out.RuleAfter,rule)
    sort.Slice(out.RuleAfter,func(i,j int)bool{return out.RuleAfter[i].Priority<out.RuleAfter[j].Priority})
   }
   l:=stage.Plan.Ledger
   if rule.Family==kernelrules.V4{l.IPv4=out.RuleAfter}else{l.IPv6=out.RuleAfter}
   if e=l.Validate();e!=nil{return PartialReverseOperation{},e}
   return out,nil
  }
 case "attach_prior","detach_desired","release_guard","remove_desired","remove_guard":
  var candidates []firewall.Chain
  switch step.Kind{
  case "attach_prior":candidates=r.Firewall.Before
  case "detach_desired","remove_desired":candidates=r.Firewall.After.Final
  default:candidates=r.Firewall.After.Temporary
  }
  for _,c:=range candidates{
   if c.Name!=step.Name{continue}
   o,ok:=stage.Chains[c.Name]
   if !ok{return PartialReverseOperation{},fmt.Errorf("missing reverse chain observation")}
   switch step.Kind{
   case "attach_prior":
    if !o.Complete||o.Attached&&!o.First{return PartialReverseOperation{},fmt.Errorf("prior attach shape differs")}
    out.AlreadyApplied=o.Attached
   case "detach_desired","release_guard":
    if !o.Complete{return PartialReverseOperation{},fmt.Errorf("reverse detach shape differs")}
    out.AlreadyApplied=!o.Attached
   case "remove_desired","remove_guard":
    if o.Attached||o.PrefixLength<0||o.PrefixLength>len(c.Rules){return PartialReverseOperation{},fmt.Errorf("reverse cleanup shape differs")}
    out.AlreadyApplied=!o.Exists
   }
   out.RequiresRestoredProof=step.Kind=="release_guard"||step.Kind=="remove_desired"||step.Kind=="remove_guard"
   copyChain:=c;copyChain.Rules=make([][]string,len(c.Rules))
   for i,rule:=range c.Rules{copyChain.Rules[i]=append([]string(nil),rule...)}
   out.Chain=&copyChain
   return out,nil
  }
 case "prove_restored","prove_final":
  out.RequiresRestoredProof=true
  return out,nil
 }
 return PartialReverseOperation{},fmt.Errorf("unbound reverse operation")
}
