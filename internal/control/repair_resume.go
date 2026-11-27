package control

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// ResumeRepair resumes a confirmed guarded repair or its verified cleanup.
// It may add missing committed rules; it never selects a destination.
func(c Controller) ResumeRepair(ctx context.Context,runner systemio.Runner,gate RepairGate)(RepairResult,error){
 return c.resumeRepair(ctx,runner,gate,nil)
}
func(c Controller) ResumeRepairObserved(ctx context.Context,runner systemio.Runner,gate RepairGate,digest string)(RepairResult,error){
 return c.resumeRepair(ctx,runner,gate,&digest)
}
func(c Controller) resumeRepair(ctx context.Context,runner systemio.Runner,gate RepairGate,digest *string)(out RepairResult,err error){
 if runner==nil||gate==nil{return out,fmt.Errorf("repair adapters required")}
 lock,err:=runlock.Acquire(c.LockPath);if err!=nil{return out,err}
 defer func(){err=errors.Join(err,lock.Release())}()
 rec,err:=c.Journal.Load();if err!=nil{return out,errors.Join(ErrRecoveryRequired,err)}
 if e:=checkObservedJournal(rec,digest);e!=nil{return out,errors.Join(ErrRecoveryRequired,e)}
 if rec==nil{return out,nil}
 fail:=func(e error)(RepairResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 guarded:=rec.Phase=="repair_rules"||rec.Phase=="repair_attach"||rec.Phase=="repair_verify"
 early:=rec.Phase=="repair_prepare"||rec.Phase=="repair_guard"
 if early&&rec.Repair==nil{return fail(fmt.Errorf("legacy repair lacks initial attachment evidence"))}
 if !early&&!guarded&&rec.Phase!="repair_release"&&rec.Phase!="repair_cleanup"{return fail(fmt.Errorf("repair phase %s is not eligible",rec.Phase))}
 s,e:=gate.Desired(ctx);if e!=nil{return fail(e)}
 if rec.Identity==nil||rec.Firewall==nil||!reflect.DeepEqual(*rec.Identity,s.Identity)||
 rec.Transition.IntentFingerprint!=s.Intent||!reflect.DeepEqual(rec.Transition.Previous,s.Assignments)||
 !reflect.DeepEqual(rec.Transition.Desired,s.Assignments)||!reflect.DeepEqual(rec.After,s.Ledger)||
 !reflect.DeepEqual(rec.Firewall.After.Temporary,s.Temporary)||len(s.Final)!=3||len(s.Temporary)!=2{return fail(fmt.Errorf("repair journal identity mismatch"))}
 all,e:=rec.plannedChains();if e!=nil{return fail(e)}
 if rec.Phase!="repair_prepare"&&len(all)!=len(rec.Stages){return fail(fmt.Errorf("incomplete stage evidence"))}
 for _,v:=range rec.Stages{if v.Status!="created_complete"&&!(rec.Phase=="repair_prepare"&&v.Status=="started"){return fail(fmt.Errorf("unconfirmed stage %s",v.Name))}}
 specs:=append(append([]firewall.Chain{},rec.Firewall.Before...),rec.Firewall.After.Final...)
 if len(specs)!=len(s.Final){return fail(fmt.Errorf("incomplete final specs"))}
 for _,v:=range s.Final{
  match:=false;for _,z:=range specs{if reflect.DeepEqual(v,z){match=true}}
  if !match{return fail(fmt.Errorf("final specification mismatch"))}
 }
 if early{
  actual,e:=observeRepair(ctx,runner,s);if e!=nil{return fail(e)}
  if e=validateEarlyRepair(*rec,s,actual);e!=nil{return fail(e)}
  if e=auditRepair(ctx,gate,s,actual);e!=nil{return fail(e)}
  out.Changed=true
  if rec.Phase=="repair_prepare"{return c.prepareRepair(ctx,runner,gate,s,rec,actual,out)}
  return c.finishRepair(ctx,runner,gate,s,rec,actual,out)
 }
 if guarded{
  actual,e:=observeRepair(ctx,runner,s);if e!=nil{return fail(e)}
  if e=validateGuardedRepair(*rec,s,actual);e!=nil{return fail(e)}
  live:=append(append([]firewall.Chain{},s.Final...),s.Temporary...)
  if e=gate.Audit(ctx,s,actual.Ledger,live);e!=nil{return fail(e)}
  out.Changed=true
  return c.finishRepair(ctx,runner,gate,s,rec,actual,out)
 }
 d:=firewall.Driver{Runner:runner}
 inspect:=func()([]firewall.Chain,[]firewall.Chain,error){
  a,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return nil,nil,e}
  b,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return nil,nil,e}
  if e=s.Ledger.Verify(a,b);e!=nil{return nil,nil,e}
  var release,remove,live []firewall.Chain
  for i,v:=range s.Final{
   o,e:=d.Inspect(ctx,v);if e!=nil{return nil,nil,e}
   if !o.Complete||!o.Attached{return nil,nil,fmt.Errorf("final chain not intact: %s",v.Name)}
   live=append(live,v)
   if i==2{if !o.First{return nil,nil,fmt.Errorf("mark chain not first")};continue}
   tmp:=s.Temporary[i]
   t,e:=d.Inspect(ctx,tmp);if e!=nil{return nil,nil,e}
   if rec.Phase=="repair_release"{
    if !t.Complete{return nil,nil,fmt.Errorf("temporary chain missing or partial")}
    if t.Attached{
     if t.Position+o.Position!=3||t.Position==o.Position{return nil,nil,fmt.Errorf("unsafe temporary order")}
     release=append(release,tmp)
    }else if !o.First{return nil,nil,fmt.Errorf("final chain not first")}
   }else{
    if t.Attached||!o.First{return nil,nil,fmt.Errorf("unexpected cleanup jump")}
   }
   if t.Exists{
    observed:=tmp;observed.Rules=tmp.Rules[:t.PrefixLength]
    live=append(live,observed)
    if !t.Attached{remove=append(remove,tmp)}
   }
  }
  if e=gate.Audit(ctx,s,s.Ledger,live);e!=nil{return nil,nil,e}
  return release,remove,nil
 }
 if rec.Phase=="repair_release"{
  for{
   pending,_,e:=inspect();if e!=nil{return fail(e)}
   if len(pending)==0{break}
   if e=d.Detach(ctx,pending[0]);e!=nil{return fail(e)}
   out.Changed=true
  }
  rec.Phase="repair_cleanup"
  if e=c.Journal.Save(*rec);e!=nil{return fail(e)}
 }
 for{
  _,pending,e:=inspect();if e!=nil{return fail(e)}
  if len(pending)==0{break}
  if e=d.RemoveDetached(ctx,pending[0]);e!=nil{return fail(e)}
  out.Changed=true
 }
 if e=ctx.Err();e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
