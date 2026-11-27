package control

import(
 "context"
 "errors"
 "fmt"
 "reflect"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// RepairEvidence captures initial attachment state separately from
// creation receipts. Legacy repair journals lack early resume evidence.
type RepairEvidence struct{
 InitialAttached []string `json:"initial_attached,omitempty"`
 Guards []StageEvidence `json:"guards,omitempty"`
}
func(r Record)validateRepairEvidence()error{
 if r.Repair==nil{return nil}
 if !strings.HasPrefix(r.Phase,"repair_")||r.Forward!=nil||r.Firewall==nil||r.Identity==nil||r.Identity.BeforeAbsent||r.Identity.BeforeDigest!=r.Identity.AfterDigest||r.Transition.PreviousIntentFingerprint!=""||r.Result!=nil{return fmt.Errorf("invalid repair evidence")}
 if len(r.Firewall.After.Temporary)!=2||len(r.Firewall.Before)+len(r.Firewall.After.Final)!=3{return fmt.Errorf("invalid repair chain coverage")}
 seen:=map[string]bool{}
 for _,n:=range r.Repair.InitialAttached{
  found:=false;for _,v:=range r.Firewall.Before{if v.Name==n{found=true}}
  if seen[n]||!found{return fmt.Errorf("invalid initial attachment receipt")}
  seen[n]=true
 }
 g:=r.Repair.Guards
 if len(g)>2||(r.Phase=="repair_prepare"&&len(g)!=0){return fmt.Errorf("invalid repair guard count")}
 for i,v:=range g{
  if v.Name!=r.Firewall.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(g)-1&&v.Status!="attached"){return fmt.Errorf("invalid repair guard receipt")}
 }
 if r.Phase!="repair_prepare"&&r.Phase!="repair_guard"&&(len(g)!=2||g[1].Status!="attached"){return fmt.Errorf("incomplete repair guard receipts")}
 if r.Phase!="repair_prepare"{
  all,e:=r.plannedChains();if e!=nil{return e}
  if len(all)!=len(r.Stages){return fmt.Errorf("incomplete repair stages")}
  for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("unconfirmed repair stage")}}
 }
 return nil
}
func initiallyAttached(r Record,name string)bool{
 if r.Repair!=nil{for _,v:=range r.Repair.InitialAttached{if v==name{return true}}}
 return false
}
func validateEarlyRepair(r Record,s RepairSpec,a repairObservation)error{
 if r.Repair==nil||!reflect.DeepEqual(r.Before,a.Ledger){return fmt.Errorf("initial repair ledger changed")}
 all,e:=r.plannedChains();if e!=nil{return e}
 for _,v:=range r.Firewall.Before{
  o:=a.Chains[v.Name]
  if !o.Complete{return fmt.Errorf("existing final disappeared")}
 }
 for i,v:=range all{
  o:=a.Chains[v.Name]
  confirmed:=i<len(r.Stages)&&r.Stages[i].Status=="created_complete"
  if confirmed{
   if !o.Complete{return fmt.Errorf("confirmed stage disappeared")}
  }else if o.Exists{return fmt.Errorf("unconfirmed repair stage exists")}
 }
 for i,v:=range s.Final{
  o:=a.Chains[v.Name]
  pos:=0;if initiallyAttached(r,v.Name){pos=1}
  if i<2{
   t:=a.Chains[s.Temporary[i].Name]
   status:="not_started";if i<len(r.Repair.Guards){status=r.Repair.Guards[i].Status}
   if status=="attached"&&!t.Attached{return fmt.Errorf("confirmed repair guard disappeared")}
   if status=="not_started"&&t.Attached{return fmt.Errorf("unrecorded repair guard")}
   if t.Attached{
    if r.Phase!="repair_guard"||!t.First||!t.Complete{return fmt.Errorf("unsafe repair guard order")}
    if pos==1{pos=2}
   }
  }
  if o.Position!=pos||o.Attached!=(pos>0){return fmt.Errorf("initial final attachment changed")}
 }
 return nil
}
func auditRepair(ctx context.Context,g RepairGate,s RepairSpec,a repairObservation)error{
 var live []firewall.Chain
 for _,v:=range append(append([]firewall.Chain{},s.Final...),s.Temporary...){if a.Chains[v.Name].Exists{live=append(live,v)}}
 return g.Audit(ctx,s,a.Ledger,live)
}
// prepareRepair runs under the existing lock, never adopts a started
// existing object, and rechecks the exact initial observation before writes.
func(c Controller)prepareRepair(ctx context.Context,runner systemio.Runner,g RepairGate,s RepairSpec,r *Record,expect repairObservation,out RepairResult)(RepairResult,error){
 fail:=func(e error)(RepairResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 d:=firewall.Driver{Runner:runner}
 check:=func()error{
  a,e:=observeRepair(ctx,runner,s);if e!=nil{return e}
  if !reflect.DeepEqual(a,expect){return fmt.Errorf("repair preparation changed")}
  if e=validateEarlyRepair(*r,s,a);e!=nil{return e}
  return auditRepair(ctx,g,s,a)
 }
 stages,e:=r.plannedChains();if e!=nil{return fail(e)}
 for i,v:=range stages{
  if e=check();e!=nil{return fail(e)}
  if i<len(r.Stages){
   if r.Stages[i].Status=="created_complete"{continue}
   if r.Stages[i].Status!="started"{return fail(fmt.Errorf("ambiguous repair stage"))}
  }else{
   if e=r.updateStage(v,"started");e!=nil{return fail(e)}
   if e=c.Journal.Save(*r);e!=nil{return fail(e)}
  }
  created,se:=d.StageTracked(ctx,v)
  status:="uncertain";if created{status="created_partial";if se==nil{status="created_complete"}}
  if e=r.updateStage(v,status);e!=nil{return fail(e)}
  if e=c.Journal.Save(*r);e!=nil{return fail(e)}
  if se!=nil{return fail(se)}
  if !created{return fail(fmt.Errorf("creation not confirmed"))}
  expect.Chains[v.Name]=firewall.Observation{Exists:true,Complete:true,PrefixLength:len(v.Rules)}
  out.CreatedChains=append(out.CreatedChains,v.Name)
 }
 if e=check();e!=nil{return fail(e)}
 r.Phase="repair_guard"
 if e=c.Journal.Save(*r);e!=nil{return fail(e)}
 return c.finishRepair(ctx,runner,g,s,r,expect,out)
}
