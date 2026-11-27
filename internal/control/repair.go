package control

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// RepairSpec comes from a validated boot-bound committed record under lock.
// It never represents a new adaptive decision.
type RepairSpec struct {
 Identity RecoveryIdentity
 Intent string
 Assignments []routing.Assignment
 Ledger kernelrules.Ledger
 Final,Temporary []firewall.Chain
}
type RepairGate interface{
 Desired(context.Context)(RepairSpec,error)
 Audit(context.Context,RepairSpec,kernelrules.Ledger,[]firewall.Chain)error
}
type RepairResult struct{
 Changed bool `json:"changed"`
 Complete bool `json:"complete"`
 AddedRules int `json:"added_rules"`
 CreatedChains []string `json:"created_chains,omitempty"`
}
type repairObservation struct{
 Ledger kernelrules.Ledger
 Chains map[string]firewall.Observation
}
func observeRepair(ctx context.Context,runner systemio.Runner,s RepairSpec)(repairObservation,error){
 var out repairObservation
 out.Chains=map[string]firewall.Observation{}
 a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return out,e}
 b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return out,e}
 out.Ledger.IPv4,e=knownSubset(kernelrules.V4,a,s.Ledger.IPv4,nil);if e!=nil{return out,e}
 out.Ledger.IPv6,e=knownSubset(kernelrules.V6,b,s.Ledger.IPv6,nil);if e!=nil{return out,e}
 d:=firewall.Driver{Runner:runner}
 for _,c:=range append(append([]firewall.Chain{},s.Final...),s.Temporary...){
  if _,ok:=out.Chains[c.Name];ok{return out,fmt.Errorf("duplicate repair chain")}
  o,e:=d.Inspect(ctx,c);if e!=nil{return out,e}
  if o.Exists&&!o.Complete{return out,fmt.Errorf("partial chain %s",c.Name)}
  out.Chains[c.Name]=o
 }
 return out,nil
}
func sameRepairLedger(a,b kernelrules.Ledger)bool{
 return reflect.DeepEqual(a,b)
}
func(c Controller) Repair(ctx context.Context,runner systemio.Runner,gate RepairGate)(out RepairResult,err error){
 if runner==nil||gate==nil{return out,fmt.Errorf("repair adapters required")}
 lock,err:=runlock.Acquire(c.LockPath);if err!=nil{return out,err}
 defer func(){err=errors.Join(err,lock.Release())}()
 pending,err:=c.Journal.Load();if err!=nil{return out,errors.Join(ErrRecoveryRequired,err)}
 if pending!=nil{return out,ErrRecoveryRequired}
 s,err:=gate.Desired(ctx);if err!=nil{return out,err}
 if e:=s.Identity.Validate();e!=nil{return out,e}
 if s.Identity.BeforeAbsent||s.Identity.BeforeDigest!=s.Identity.AfterDigest||len(s.Final)!=3||len(s.Temporary)!=2||len(s.Assignments)==0{return out,fmt.Errorf("invalid established repair spec")}
 if e:=s.Ledger.Validate();e!=nil{return out,e}
 observed,e:=observeRepair(ctx,runner,s);if e!=nil{return out,e}
 expect:=observed
 all:=append(append([]firewall.Chain{},s.Final...),s.Temporary...)
 var missing,existing []firewall.Chain
 for _,v:=range s.Final{
  o:=expect.Chains[v.Name]
  if !o.Exists{missing=append(missing,v)}else{
   if o.Attached&&!o.First{return out,fmt.Errorf("reordered final chain %s",v.Name)}
   existing=append(existing,v)
  }
 }
 for _,v:=range s.Temporary{if expect.Chains[v.Name].Exists{return out,fmt.Errorf("unowned temporary chain %s",v.Name)}}
 check:=func()error{
  actual,e:=observeRepair(ctx,runner,s);if e!=nil{return e}
  if !reflect.DeepEqual(actual,expect){return fmt.Errorf("repair observation changed")}
  var live []firewall.Chain
  for _,v:=range all{if actual.Chains[v.Name].Exists{live=append(live,v)}}
  return gate.Audit(ctx,s,actual.Ledger,live)
 }
 if e=check();e!=nil{return out,e}
 intact:=len(missing)==0&&len(expect.Ledger.IPv4)==len(s.Ledger.IPv4)&&len(expect.Ledger.IPv6)==len(s.Ledger.IPv6)
 for _,v:=range s.Final{intact=intact&&expect.Chains[v.Name].First}
 if intact{out.Complete=true;return out,nil}
 rec:=Record{Schema:Schema,Phase:"repair_prepare",Transition:routing.Transition{IntentFingerprint:s.Intent,Previous:s.Assignments,Desired:s.Assignments},Before:expect.Ledger,After:s.Ledger,Identity:&s.Identity,Firewall:&FirewallRecord{Before:existing,After:firewall.Plan{Final:missing,Temporary:s.Temporary}}}
 if e=c.Journal.Save(rec);e!=nil{return out,e}
 out.Changed=true
 fail:=func(e error)(RepairResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 d:=firewall.Driver{Runner:runner}
 // Create only missing objects. Existing exact objects are never replaced.
 stages,e:=rec.plannedChains();if e!=nil{return fail(e)}
 for _,v:=range stages{
  if e=check();e!=nil{return fail(e)}
  if e=rec.updateStage(v,"started");e!=nil{return fail(e)}
  if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  created,stageErr:=d.StageTracked(ctx,v)
  status:="uncertain";if created{status="created_partial";if stageErr==nil{status="created_complete"}}
  if e=rec.updateStage(v,status);e!=nil{return fail(e)}
  if e=c.Journal.Save(rec);e!=nil{return fail(e)}
  if stageErr!=nil{return fail(stageErr)}
  if !created{return fail(fmt.Errorf("creation not confirmed"))}
  expect.Chains[v.Name]=firewall.Observation{Exists:true,Complete:true,PrefixLength:len(v.Rules)}
  out.CreatedChains=append(out.CreatedChains,v.Name)
 }
 return c.finishRepair(ctx,runner,gate,s,&rec,expect,out,false)
}

// finishRepair runs under the existing control lock, with staged objects
// and either no attached temporary guards (fresh repair) or both confirmed
// guards intact (resumed guarded repair).
func(c Controller) finishRepair(ctx context.Context,runner systemio.Runner,gate RepairGate,s RepairSpec,rec *Record,expect repairObservation,out RepairResult,resuming bool)(RepairResult,error){
 var e error
 all:=append(append([]firewall.Chain{},s.Final...),s.Temporary...)
 fail:=func(e error)(RepairResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 phase:=func(p string)error{rec.Phase=p;return c.Journal.Save(*rec)}
 d:=firewall.Driver{Runner:runner}
 check:=func()error{
  actual,e:=observeRepair(ctx,runner,s);if e!=nil{return e}
  if !reflect.DeepEqual(actual,expect){return fmt.Errorf("repair observation changed")}
  var live []firewall.Chain
  for _,v:=range all{if actual.Chains[v.Name].Exists{live=append(live,v)}}
  return gate.Audit(ctx,s,actual.Ledger,live)
 }
 // Track exact expected parent positions; the only permitted shifts are
 // the jumps we insert/delete ourselves.
 setPosition:=func(v firewall.Chain,pos int){
  o:=expect.Chains[v.Name];old:=o.Position
  for _,z:=range all{
   if z.Name==v.Name||z.Binary!=v.Binary||z.Table!=v.Table||z.Parent!=v.Parent{continue}
   q:=expect.Chains[z.Name];if !q.Attached{continue}
   if old>0&&q.Position>old{q.Position--}
   if pos>0&&q.Position>=pos{q.Position++}
   q.First=q.Position==1;expect.Chains[z.Name]=q
  }
  o.Position=pos;o.Attached=pos>0;o.First=pos==1;expect.Chains[v.Name]=o
 }
 attach:=func(v firewall.Chain)error{
  if e:=check();e!=nil{return e}
  if e:=d.AttachFirst(ctx,v);e!=nil{return e}
  setPosition(v,1);return check()
 }
 if !resuming{
  if e=phase("repair_guard");e!=nil{return fail(e)}
  for _,v:=range s.Temporary{if e=attach(v);e!=nil{return fail(e)}}
 }
 if rec.Phase!="repair_attach"&&rec.Phase!="repair_verify"{
 if e=phase("repair_rules");e!=nil{return fail(e)}
 for _,v:=range []struct{f kernelrules.Family;current,want []kernelrules.Rule}{{kernelrules.V4,expect.Ledger.IPv4,s.Ledger.IPv4},{kernelrules.V6,expect.Ledger.IPv6,s.Ledger.IPv6}}{
  if e=check();e!=nil{return fail(e)}
  if len(v.current)==len(v.want){continue}
  // Initial/current ledger is a strict subset; Reconcile cannot delete
  // anything here. Both temporary guards were checked above.
  if e=kernelrules.Reconcile(ctx,runner,v.f,v.current,v.want);e!=nil{return fail(e)}
  out.AddedRules+=len(v.want)-len(v.current)
  if v.f==kernelrules.V4{expect.Ledger.IPv4=append([]kernelrules.Rule(nil),v.want...)}else{expect.Ledger.IPv6=append([]kernelrules.Rule(nil),v.want...)}
  if e=check();e!=nil{return fail(e)}
 }
 }
 if rec.Phase!="repair_verify"{
 if e=phase("repair_attach");e!=nil{return fail(e)}
 for _,v:=range s.Final{
  if !expect.Chains[v.Name].Attached{if e=attach(v);e!=nil{return fail(e)}}
 }
 }
 if e=phase("repair_verify");e!=nil{return fail(e)}
 if e=check();e!=nil{return fail(e)}
 if !sameRepairLedger(expect.Ledger,s.Ledger){return fail(fmt.Errorf("incomplete repaired ledger"))}
 for i,v:=range s.Temporary{
  a,b:=expect.Chains[v.Name],expect.Chains[s.Final[i].Name]
  if !a.Attached||!b.Attached||a.Position+b.Position!=3||a.Position==b.Position{return fail(fmt.Errorf("unexpected repair guard ordering"))}
 }
 if !expect.Chains[s.Final[2].Name].First{return fail(fmt.Errorf("mark chain not first"))}
 if e=phase("repair_release");e!=nil{return fail(e)}
 for _,v:=range s.Temporary{
  if e=check();e!=nil{return fail(e)}
  if e=d.Detach(ctx,v);e!=nil{return fail(e)}
  setPosition(v,0)
  if e=check();e!=nil{return fail(e)}
 }
 for _,v:=range s.Final{if !expect.Chains[v.Name].First{return fail(fmt.Errorf("final chain not first"))}}
 if e=phase("repair_cleanup");e!=nil{return fail(e)}
 for _,v:=range s.Temporary{
  if e=check();e!=nil{return fail(e)}
  if e=d.RemoveDetached(ctx,v);e!=nil{return fail(e)}
  expect.Chains[v.Name]=firewall.Observation{}
 }
 if e=check();e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
