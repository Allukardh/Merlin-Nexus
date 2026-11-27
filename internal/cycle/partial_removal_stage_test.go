package cycle

import(
 "context"
 "fmt"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

func stagePartialFixture(t *testing.T,f recoveryFixture,r *control.Record){
 t.Helper();ctx:=context.Background();d:=firewall.Driver{Runner:f.k}
 for _,c:=range append(append([]firewall.Chain{},r.Firewall.After.Final...),r.Firewall.After.Temporary...){
  if e:=d.Stage(ctx,c);e!=nil{t.Fatal(e)}
  r.Stages=append(r.Stages,control.StageEvidence{Name:c.Name,Status:"created_complete"})
 }
 r.Phase="partial_guard"
 for _,c:=range r.Firewall.After.Temporary{if e:=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)};r.PartialRemoval.Guards=append(r.PartialRemoval.Guards,control.StageEvidence{Name:c.Name,Status:"attached"})}
 r.Phase="partial_swap"
}
func swapPartialFixture(t *testing.T,f recoveryFixture,r *control.Record){
 t.Helper();ctx:=context.Background();d:=firewall.Driver{Runner:f.k}
 for i,c:=range r.Firewall.After.Final{
  if e:=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)};r.PartialRemoval.Swap=append(r.PartialRemoval.Swap,control.StageEvidence{Name:c.Name,Status:"attached"})
  old:=r.Firewall.Before[i]
  if e:=d.Detach(ctx,old);e!=nil{t.Fatal(e)};r.PartialRemoval.Swap=append(r.PartialRemoval.Swap,control.StageEvidence{Name:old.Name,Status:"detached"})
 }
 r.Phase="partial_rules"
}
func deletePartialFixture(t *testing.T,f recoveryFixture,r *control.Record){
 t.Helper();ctx:=context.Background()
 del,e:=r.PartialRemovalDeletes();if e!=nil{t.Fatal(e)}
 if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V4,r.Before.IPv4,r.After.IPv4);e!=nil{t.Fatal(e)}
 if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V6,r.Before.IPv6,r.After.IPv6);e!=nil{t.Fatal(e)}
 for _,v:=range append(append([]kernelrules.Rule{},del.IPv4...),del.IPv6...){r.PartialRemoval.Rules=append(r.PartialRemoval.Rules,control.StageEvidence{Name:fmt.Sprintf("%s/%d",v.Family,v.Priority),Status:"deleted"})}
 r.Phase="partial_verify"
}
func TestPartialRemovalStageCoverageAndReceipts(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,overlay)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  r:=*v.Record;ev:=r.PartialRemoval;d:=firewall.Driver{Runner:f.k}
  check:=func(ok bool){t.Helper();n:=f.k.writes;out,e:=control.InspectPartialRemovalStage(ctx,f.k,r);if (e==nil)!=ok||out.ApplyEnabled||f.k.writes!=n{t.Fatal(r.Phase,out,e)}}
  check(true)
  for _,c:=range append(append([]firewall.Chain{},r.Firewall.After.Final...),r.Firewall.After.Temporary...){
   r.Stages=append(r.Stages,control.StageEvidence{Name:c.Name,Status:"started"});check(true)
   if e=d.Stage(ctx,c);e!=nil{t.Fatal(e)}
   check(false) // exact matching unconfirmed object is not owned
   r.Stages[len(r.Stages)-1].Status="created_complete";check(true)
  }
  r.Phase="partial_guard";check(true)
  for _,c:=range r.Firewall.After.Temporary{
   if e=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)}
   check(false)
   ev.Guards=append(ev.Guards,control.StageEvidence{Name:c.Name,Status:"started"});check(true)
   ev.Guards[len(ev.Guards)-1].Status="attached";check(true)
  }
  r.Phase="partial_swap";check(true)
  for i,c:=range r.Firewall.After.Final{
   old:=r.Firewall.Before[i]
   if e=d.Detach(ctx,old);e!=nil{t.Fatal(e)}
   check(false) // coverage gap, no new jump
   if e=d.AttachFirst(ctx,old);e!=nil{t.Fatal(e)}
   if i<2{guard:=r.Firewall.After.Temporary[i];if e=d.Detach(ctx,guard);e!=nil{t.Fatal(e)};if e=d.AttachFirst(ctx,guard);e!=nil{t.Fatal(e)}}
   check(true)
   ev.Swap=append(ev.Swap,control.StageEvidence{Name:c.Name,Status:"started"});check(true)
   if e=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)};check(true)
   ev.Swap[len(ev.Swap)-1].Status="attached";check(true)
   if e=d.Detach(ctx,old);e!=nil{t.Fatal(e)};check(false)
   ev.Swap=append(ev.Swap,control.StageEvidence{Name:old.Name,Status:"started"});check(true)
   ev.Swap[len(ev.Swap)-1].Status="detached";check(true)
  }
  r.Phase="partial_rules";check(true)
  // Retained shared mark is mandatory even during rule convergence.
  retained:=r.After.IPv6[0];raw:=f.k.rules["-6"][retained.Priority]
  delete(f.k.rules["-6"],retained.Priority);check(false);f.k.rules["-6"][retained.Priority]=raw
  del,e:=r.PartialRemovalDeletes();if e!=nil{t.Fatal(e)}
  for _,v:=range append(append([]kernelrules.Rule{},del.IPv4...),del.IPv6...){
   raw:=f.k.rules[string(v.Family)][v.Priority]
   delete(f.k.rules[string(v.Family)],v.Priority);check(false)
   ev.Rules=append(ev.Rules,control.StageEvidence{Name:fmt.Sprintf("%s/%d",v.Family,v.Priority),Status:"started"});check(true)
   ev.Rules[len(ev.Rules)-1].Status="deleted";check(true)
   f.k.rules[string(v.Family)][v.Priority]=raw;check(false);delete(f.k.rules[string(v.Family)],v.Priority)
  }
  r.Phase="partial_verify";check(true)
  r.Phase="partial_persist";check(true)
  r.Phase="partial_release";check(true)
  for i,c:=range r.Firewall.After.Temporary{
   if e=d.Detach(ctx,c);e!=nil{t.Fatal(e)};check(false)
   ev.Released=append(ev.Released,control.StageEvidence{Name:c.Name,Status:"started"});check(true)
   ev.Released[i].Status="released";check(true)
  }
  r.Phase="partial_cleanup";check(true)
  for _,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){
   ev.Removed=append(ev.Removed,control.StageEvidence{Name:c.Name,Status:"started"});check(true)
   if e=d.RemoveDetached(ctx,c);e!=nil{t.Fatal(e)};check(true)
   ev.Removed[len(ev.Removed)-1].Status="removed";check(true)
  }
  out,e:=control.InspectPartialRemovalStage(ctx,f.k,r);if e!=nil||!reflect.DeepEqual(out.Plan.Ledger,r.After)||!reflect.DeepEqual(out.Plan.Observed,r.Firewall.After.Final){t.Fatal(out,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 }
}
