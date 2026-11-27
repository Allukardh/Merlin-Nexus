package cycle

import (
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestPartialSpecialistSelectionIsExplicitAndReadOnly(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,x:=expandedPending(t,f,"partial_rules")
 life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p)
 if e!=nil||life.Partial==nil||life.PendingDigest!=x{t.Fatal(life,e)}
 n:=f.k.writes;raw:=files.raw
 refuse:=func(expected LifecycleInspection,choice PartialInspectionChoice){
  t.Helper()
  v,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,expected,choice)
  if e==nil||!reflect.DeepEqual(v,PartialSpecialistInspection{})||f.k.writes!=n{t.Fatal(choice,v,e)}
 }
 refuse(life,"")
 refuse(life,InspectPartialReverseResume)
 bad:=life;bad.PendingDigest="stale";refuse(bad,InspectPartialForward)
 bad=life;bad.CommittedDigest="stale";refuse(bad,InspectPartialReverseStart)
 bad=life;bad.Proposal.Action="recover_intent";refuse(bad,InspectPartialForward)
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 refuse(life,InspectPartialForward);if e=lock.Release();e!=nil{t.Fatal(e)}
 forward,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialForward)
 if e!=nil||!forward.EvidenceComplete||forward.ApplyEnabled||forward.Choice!=InspectPartialForward||forward.Forward==nil||forward.Reverse!=nil||forward.Forward.ProofBoundary!="retained_only"||forward.Forward.Routes.Complete||!reflect.DeepEqual(forward.Lifecycle,&life){t.Fatal(forward,e)}
 reverse,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart)
 if e!=nil||!reverse.EvidenceComplete||reverse.ApplyEnabled||reverse.Choice!=InspectPartialReverseStart||reverse.Reverse==nil||reverse.Forward!=nil||reverse.Reverse.ProofBoundary!="retained_only"||!reflect.DeepEqual(reverse.Lifecycle,&life){t.Fatal(reverse,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if f.k.writes!=n||files.raw!=raw{t.Fatal("inspection mutated state")}
 digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
 candidate,e:=control.NewPartialReverseRecord(origin,digest,reverse.Reverse.Stage);if e!=nil{t.Fatal(e)}
 if e=f.ctl.Journal.Save(candidate);e!=nil{t.Fatal(e)}
 refuse(life,InspectPartialReverseStart)
 life,e=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 refuse(life,InspectPartialForward);refuse(life,InspectPartialReverseStart)
 resumed,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseResume)
 if e!=nil||!resumed.EvidenceComplete||resumed.ApplyEnabled||resumed.Reverse==nil||resumed.Forward!=nil||resumed.Choice!=InspectPartialReverseResume||!reflect.DeepEqual(resumed.Reverse.Stage,life.Partial.Stage)||f.k.writes!=n{t.Fatal(resumed,e)}
}
 
func TestPartialSpecialistFailureNeverFallsBack(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;f.k.nativeReturnWrong6=true}}
 result,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)
 if e==nil||result.Committed||result.Complete{t.Fatal(result,e)}
 origin,x:=expandedPending(t,f,"partial_verify")
 life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil||life.PendingDigest!=x{t.Fatal(life,e)}
 n:=f.k.writes;raw:=files.raw
 forward,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialForward)
 if e==nil||!reflect.DeepEqual(forward,PartialSpecialistInspection{}){t.Fatal("forward failure selected alternative",forward,e)}
 // A fresh explicit reverse selection is valid even when forward proof
 // fails; it proves retained routes only, not permission to mutate.
 reverse,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart)
 if e!=nil||!reverse.EvidenceComplete||reverse.Reverse==nil||reverse.Forward!=nil||reverse.ApplyEnabled{t.Fatal(reverse,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if f.k.writes!=n||files.raw!=raw{t.Fatal("inspection mutated evidence")}
}

func TestPartialSpecialistRejectsChangedStageWithSameJournal(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,_:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,false}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,x:=expandedPending(t,f,"partial_rules")
 life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 del,e:=origin.PartialRemovalDeletes();if e!=nil||len(del.IPv4)!=1{t.Fatal(del,e)}
 // Simulate external completion of the already started deletion,
 // without changing the journal. Both shapes are structurally legal.
 delete(f.k.rules["-4"],del.IPv4[0].Priority)
 n:=f.k.writes
 for _,choice:=range []PartialInspectionChoice{InspectPartialForward,InspectPartialReverseStart}{
  v,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,choice)
  if e==nil||!reflect.DeepEqual(v,PartialSpecialistInspection{})||f.k.writes!=n{t.Fatal(v,e)}
 }
 fresh,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p)
 if e!=nil||fresh.Partial==nil||fresh.PendingDigest!=x||reflect.DeepEqual(life.Partial.Stage,fresh.Partial.Stage){t.Fatal(fresh,e)}
 v,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,fresh,InspectPartialReverseStart)
 if e!=nil||!v.EvidenceComplete||v.Reverse==nil||v.ApplyEnabled||f.k.writes!=n{t.Fatal(v,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
}

func TestPartialSpecialistRejectsChangeDuringSelectedProof(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,_:=expandedPending(t,f,"partial_rules")
 life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 n:=f.k.writes;raw:=files.raw
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 for _,choice:=range []PartialInspectionChoice{InspectPartialForward,InspectPartialReverseStart}{
  hits:=0
  r.onRoute=func(args []string)(string,bool){
   hits++
   files.raw=raw+"<0>Other>192.0.2.99>>WGC3"
   return "",false
  }
  v,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,choice)
  if e==nil||!reflect.DeepEqual(v,PartialSpecialistInspection{})||hits==0||f.k.writes!=n{t.Fatal(choice,v,e,hits)}
  files.raw=raw;r.onRoute=nil
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  v,e=g.InspectPartialSpecialist(ctx,f.ctl,p,life,choice)
  if e!=nil||!v.EvidenceComplete||v.ApplyEnabled||f.k.writes!=n{t.Fatal(v,e)}
 }
 cancelled,cancel:=context.WithCancel(ctx);cancel()
 v,e:=g.InspectPartialSpecialist(cancelled,f.ctl,p,life,InspectPartialForward)
 if e==nil||!reflect.DeepEqual(v,PartialSpecialistInspection{})||f.k.writes!=n{t.Fatal(v,e)}
}
