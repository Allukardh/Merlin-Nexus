package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPendingPartialRemovalProofAndCommittedSide(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil||v.Plan==nil{t.Fatal(v,e)}
  r:=*v.Record;after:=v.Plan.After
  save:=func()string{
   t.Helper();if e:=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
   j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
   x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
   return x
  }
  digest:=save()
  runner:=&retirementProofRunner{k:f.k};g.Runner=runner
  refuse:=func(label,x string){
   t.Helper();n:=f.k.writes
   out,e:=g.InspectPendingPartialRemoval(ctx,f.ctl,p,x)
   if e==nil||out.EvidenceComplete||out.Routes.Complete||out.Routes.Retained.Complete||out.ApplyEnabled||f.k.writes!=n{t.Fatal(label,out,e)}
  }
  check:=func(boundary,side string){
   t.Helper();n:=f.k.writes
   out,e:=g.InspectPendingPartialRemoval(ctx,f.ctl,p,digest)
   if e!=nil||!out.EvidenceComplete||out.ApplyEnabled||out.ProofBoundary!=boundary||out.CommittedSide!=side||out.JournalFingerprint!=digest||!out.Routes.Retained.Complete||out.Routes.Complete!=(boundary!="retained_only")||f.k.writes!=n{t.Fatal(r.Phase,out,e)}
   life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p)
   choices:=[]string{"inspect_forward"}
   if overlay&&(r.Phase=="partial_rules"||r.Phase=="partial_verify")&&side=="before"{choices=append(choices,"inspect_reverse_start")}
   if e!=nil||life.Proposal.Action!="blocked"||life.Proposal.NeedsSample||life.Proposal.ApplyEnabled||life.Partial==nil||life.PendingDigest!=digest||life.Partial.JournalFingerprint!=digest||life.Partial.Phase!=r.Phase||life.Partial.CommittedSide!=side||life.Partial.ApplyEnabled||!life.Partial.StructuralComplete||!reflect.DeepEqual(life.Partial.Inspections,choices)||f.k.writes!=n{t.Fatal(r.Phase,life,e)}

  }
  refuse("stale fingerprint","wrong")
  lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
  refuse("lock busy",digest);if e=lock.Release();e!=nil{t.Fatal(e)}
  if len(runner.calls)!=0{t.Fatal("rejected observation reached runner")}
  check("before","before")
  stagePartialFixture(t,f,&r);digest=save();check("before","before")
  swapPartialFixture(t,f,&r);digest=save();check("retained_only","before")
  runner.onRoute=func(args []string)(string,bool){if args[0]=="-6"&&args[5]=="2001:db8::10"{return "2606:4700:4700::1111 dev wgc5 table wgc5",true};return "",false}
  check("retained_only","before") // no removed route claim mid-transition
  runner.onRoute=func(args []string)(string,bool){if args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc5 table wgc5",true};return "",false}
  refuse("retained route changed",digest)
  runner.onRoute=nil
  deletePartialFixture(t,f,&r);digest=save();check("after","before")
  f.k.nativeReturnWrong6=true;refuse("removed native postcondition",digest);f.k.nativeReturnWrong6=false
  if e=f.store.Save(after,integrationBoot);e!=nil{t.Fatal(e)}
  refuse("premature committed after",digest)
  if e=f.store.Save(prior,integrationBoot);e!=nil{t.Fatal(e)}
  r.Phase="partial_persist";digest=save();check("after","before")
  if e=f.store.Save(after,integrationBoot);e!=nil{t.Fatal(e)}
  check("after","after")
  r.Phase="partial_release";digest=save();check("after","after")
  if e=f.store.Save(prior,integrationBoot);e!=nil{t.Fatal(e)}
  refuse("release before persist",digest)
  if e=f.store.Save(after,integrationBoot);e!=nil{t.Fatal(e)}
  d:=firewall.Driver{Runner:f.k}
  for _,c:=range r.Firewall.After.Temporary{
   r.PartialRemoval.Released=append(r.PartialRemoval.Released,control.StageEvidence{Name:c.Name,Status:"started"});digest=save()
   if e=d.Detach(ctx,c);e!=nil{t.Fatal(e)}
   check("after","after")
   r.PartialRemoval.Released[len(r.PartialRemoval.Released)-1].Status="released";digest=save()
  }
  r.Phase="partial_cleanup";digest=save();check("after","after")
  raw:=files.raw
  runner.onRoute=func(args []string)(string,bool){files.raw=raw+"<0>Other>192.0.2.99>>WGC3";return "",false}
  refuse("native change during proof",digest);files.raw=raw;runner.onRoute=nil
  for _,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){
   r.PartialRemoval.Removed=append(r.PartialRemoval.Removed,control.StageEvidence{Name:c.Name,Status:"started"});digest=save()
   if e=d.RemoveDetached(ctx,c);e!=nil{t.Fatal(e)}
   check("after","after")
   r.PartialRemoval.Removed[len(r.PartialRemoval.Removed)-1].Status="removed";digest=save()
  }
  check("after","after")
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&after){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j==nil{t.Fatal(j,e)}else if x,e:=control.RecordFingerprint(*j);e!=nil||x!=digest{t.Fatal("inspection changed journal",e)}
 }
}
