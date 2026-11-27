package cycle

import (
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"

)

func TestPartialSpecialistBoundExecutionChoices(t *testing.T){
 ctx:=context.Background()
 for _,reverse:=range []bool{false,true}{
  for _,deleted:=range []bool{false,true}{
   name:="forward";if reverse{name="reverse"};if deleted{name+="_deleted"}else{name+="_present"}
   t.Run(name,func(t *testing.T){
    f,files,g,p,prior:=partialProofFixture(t,true)
    a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
    g.Runner=reverseOriginRunner{f.k,deleted}
    func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
    g.Runner=f.k
    origin,_:=expandedPending(t,f,"partial_rules")
    life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
    inspect,execute:=InspectPartialForward,ExecutePartialForwardResume
    wrong:=ExecutePartialReverseStart
    if reverse{inspect,execute=InspectPartialReverseStart,ExecutePartialReverseStart;wrong=ExecutePartialForwardResume}
    selected,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,inspect);if e!=nil||!selected.EvidenceComplete{t.Fatal(selected,e)}
    n:=f.k.writes;raw:=files.raw
    refuse:=func(v PartialSpecialistInspection,choice PartialExecutionChoice){
     t.Helper();out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,v,choice)
     if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
     if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
     if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
    }
    refuse(selected,"");refuse(selected,wrong);refuse(selected,ExecutePartialReverseResume)
    bad:=selected;bad.EvidenceComplete=false;refuse(bad,execute)
    bad=selected;copyLife:=*selected.Lifecycle;copyLife.CommittedDigest="stale";bad.Lifecycle=&copyLife;refuse(bad,execute)
    if reverse{bad=selected;v:=*selected.Reverse;v.Retained.Complete=false;bad.Reverse=&v;refuse(bad,execute)}else{bad=selected;v:=*selected.Forward;v.Routes.Retained.Complete=false;bad.Forward=&v;refuse(bad,execute)}
    out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,execute)
    if e!=nil||!out.Complete||out.Choice!=execute||files.raw!=raw{t.Fatal(out,e)}
    if reverse{
     if out.Reverse==nil||!out.Reverse.Restored||out.Forward!=nil{t.Fatal(out)}
     assertPartialReverseDone(t,f,prior,*a.Plan)
    }else{
     if out.Forward==nil||!out.Forward.Committed||out.Reverse!=nil{t.Fatal(out)}
     assertPartialDone(t,f,*a.Plan)
    }
   })
  }
 }
}

func TestPartialSpecialistBoundReverseInterruptedResume(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 selected,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart);if e!=nil{t.Fatal(e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 adds:=0
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"{adds++;if adds==1{panic("bound reverse interrupted")}}}
 func(){defer func(){if recover()!="bound reverse interrupted"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialReverseStart)}()
 j,x:=expandedPending(t,f,"partial_reverse_rules")
 n:=f.k.writes
 if out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialReverseStart);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil||life.PendingDigest!=x{t.Fatal(life,e)}
 selected,e=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseResume);if e!=nil{t.Fatal(e)}
 if out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialReverseStart);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
 raw:=files.raw
 out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialReverseResume)
 if e!=nil||!out.Complete||out.Reverse==nil||!out.Reverse.Restored||adds!=1||files.raw!=raw{t.Fatal(out,e,adds)}
 assertPartialReverseDone(t,f,prior,*a.Plan)
}

func TestPartialSpecialistBoundExecutionRejectsChangedStage(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,false}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,_:=expandedPending(t,f,"partial_rules")
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 forward,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialForward);if e!=nil{t.Fatal(e)}
 reverse,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart);if e!=nil{t.Fatal(e)}
 del,e:=origin.PartialRemovalDeletes();if e!=nil||len(del.IPv4)!=1{t.Fatal(del,e)}
 delete(f.k.rules["-4"],del.IPv4[0].Priority)
 n:=f.k.writes
 for _,tc:=range []struct{v PartialSpecialistInspection;c PartialExecutionChoice}{{forward,ExecutePartialForwardResume},{reverse,ExecutePartialReverseStart}}{
  out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,tc.v,tc.c)
  if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 }
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 // Fresh selection, same journal, newly observed stage.
 life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 reverse,e=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart);if e!=nil{t.Fatal(e)}
 out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,reverse,ExecutePartialReverseStart)
 if e!=nil||!out.Complete{t.Fatal(out,e)}
 assertPartialReverseDone(t,f,prior,*a.Plan)
}


func TestPartialSpecialistBoundExecutionRejectsChangedPersistSide(t *testing.T){
 ctx:=context.Background()
 for _,after:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  x,e:=control.RecordFingerprint(*a.Record);if e!=nil{t.Fatal(e)}
  gate:=&partialPersistInterrupt{&partialRemovalGate{g:g,c:f.ctl,p:p,expected:a.Record},after}
  func(){defer func(){if recover()!="partial persist interruption"{t.Fatal("expected persist interruption")}}();_,_=f.ctl.PartialRemovalObserved(ctx,g.Runner,gate,x,false)}()
  origin,x:=expandedPending(t,f,"partial_persist")
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
  selected,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialForward);if e!=nil{t.Fatal(e)}
  // Both persisted sides are legal at this phase. The explicit selection
  // must not silently substitute one for the other.
  want:=a.Plan.After;if after{want=prior}
  if e=f.store.Save(want,integrationBoot);e!=nil{t.Fatal(e)}
  n:=f.k.writes
  out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialForwardResume)
  if e==nil||out.Complete||f.k.writes!=n||!f.k.guarded(){t.Fatal(out,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&want){t.Fatal(st,e)}
  fresh,e:=g.InspectLifecycle(ctx,f.ctl,p)
  if e!=nil||fresh.Partial==nil||fresh.PendingDigest!=x||fresh.Partial.CommittedSide==life.Partial.CommittedSide{t.Fatal(fresh,e)}
  selected,e=g.InspectPartialSpecialist(ctx,f.ctl,p,fresh,InspectPartialForward);if e!=nil{t.Fatal(e)}
  raw:=files.raw
  out,e=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialForwardResume)
  if e!=nil||!out.Complete||out.Forward==nil||!out.Forward.Committed||files.raw!=raw{t.Fatal(out,e)}
  assertPartialDone(t,f,*a.Plan)
 }
}

func TestPartialSpecialistBoundExecutionDoesNotFallbackOnProofFailure(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 selected,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialForward);if e!=nil{t.Fatal(e)}
 // Mixed rule proof is retained-only. A subsequent failed native
 // return proof must stop forward at verify, not switch to reversal.
 f.k.nativeReturnWrong6=true
 raw:=files.raw;n:=f.k.writes
 out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialForwardResume)
 if e==nil||out.Complete||out.Reverse!=nil||out.Forward==nil||out.Forward.Committed||!f.k.guarded()||f.k.writes!=n||files.raw!=raw{t.Fatal(out,e)}
 origin,_:=expandedPending(t,f,"partial_verify")
 if origin.PartialRemoval.Reverse!=nil{t.Fatal("unexpected reverse journal")}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 selected,e=g.InspectPartialSpecialist(ctx,f.ctl,p,life,InspectPartialReverseStart);if e!=nil{t.Fatal(e)}
 out,e=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,ExecutePartialReverseStart)
 if e!=nil||!out.Complete||out.Reverse==nil||!out.Reverse.Restored||out.Forward!=nil||files.raw!=raw{t.Fatal(out,e)}
 assertPartialReverseDone(t,f,prior,*a.Plan)
}

func TestPartialSpecialistBoundAdmissionRefusesExternalChange(t *testing.T){
 ctx:=context.Background()
 for _,reverse:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,_:=expandedPending(t,f,"partial_rules")
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
  inspect,execute:=InspectPartialForward,ExecutePartialForwardResume
  if reverse{inspect,execute=InspectPartialReverseStart,ExecutePartialReverseStart}
  selected,e:=g.InspectPartialSpecialist(ctx,f.ctl,p,life,inspect);if e!=nil{t.Fatal(e)}
  n:=f.k.writes;raw:=files.raw
  refuse:=func(callCtx context.Context){
   t.Helper();out,e:=g.ExecutePartialSpecialistObserved(callCtx,f.ctl,p,selected,execute)
   if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  }
  l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
  refuse(ctx);if e=l.Release();e!=nil{t.Fatal(e)}
  cancelled,cancel:=context.WithCancel(ctx);cancel();refuse(cancelled)
  r:=&retirementProofRunner{k:f.k};g.Runner=r
  hits:=0
  r.onRoute=func(args []string)(string,bool){hits++;files.raw=raw+"<0>Other>192.0.2.99>>WGC3";return "",false}
  refuse(ctx)
  if hits==0{t.Fatal("did not reach selected proof")}
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  files.raw=raw
  // Change valid journal identity during the proof, not before admission.
  // Save may replace UpdatedUnix; retain the exact resulting record.
  hits=0;var changed *control.Record
  r.onRoute=func(args []string)(string,bool){
   hits++
   if hits==1{
    candidate:=origin
    // A started deletion has already occurred in the simulator.
    // Confirming that receipt externally produces another valid journal.
    ev:=*origin.PartialRemoval
    ev.Rules=append([]control.StageEvidence(nil),ev.Rules...)
    ev.Rules[len(ev.Rules)-1].Status="deleted"
    candidate.PartialRemoval=&ev
    if e:=f.ctl.Journal.Save(candidate);e!=nil{t.Fatal(e)}
    var e error;changed,e=f.ctl.Journal.Load();if e!=nil||changed==nil{t.Fatal(changed,e)}
   }
   return "",false
  }
  refuse(ctx)
  if hits==0||changed==nil||reflect.DeepEqual(changed,&origin){t.Fatal("journal change not exercised")}
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,changed){t.Fatal(j,e)}
  r.onRoute=nil
  // Reinspect the new durable record; never restore old evidence.
  life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
  selected,e=g.InspectPartialSpecialist(ctx,f.ctl,p,life,inspect);if e!=nil{t.Fatal(e)}
  out,e:=g.ExecutePartialSpecialistObserved(ctx,f.ctl,p,selected,execute)
  if e!=nil||!out.Complete||files.raw!=raw{t.Fatal(out,e)}
  if reverse{assertPartialReverseDone(t,f,prior,*a.Plan)}else{assertPartialDone(t,f,*a.Plan)}
 }
}
