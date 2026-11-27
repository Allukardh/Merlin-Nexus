package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func assertPartialReverseDone(t *testing.T,f recoveryFixture,prior runtime.Record,q PartialRemovalPlan){
 t.Helper();ctx:=context.Background()
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 if e=prior.Kernel.Ledger.Verify(mustRuleRead(t,f,"-4"),mustRuleRead(t,f,"-6"));e!=nil{t.Fatal(e)}
 d:=firewall.Driver{Runner:f.k}
 for _,c:=range prior.Kernel.Chains{o,e:=d.Inspect(ctx,c);if e!=nil||!o.Complete||!o.First{t.Fatal(c.Name,o,e)}}
 for _,group:=range [][]firewall.Chain{q.Firewall.Final,q.Firewall.Temporary}{
  for _,c:=range group{o,e:=d.Inspect(ctx,c);if e!=nil||o.Exists{t.Fatal(c.Name,o,e)}}
 }
 if !reflect.DeepEqual(f.k.nativeBase,q.After.Preferred){t.Fatal("native base changed")}
}

func TestPartialReverseExecuteFromBothDeletionSides(t *testing.T){
 ctx:=context.Background()
 for _,deleted:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,deleted}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,x:=expandedPending(t,f,"partial_rules")
  observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{t.Fatal(observed,e)}
  n:=f.k.writes
  bad:=observed;bad.Stage.Plan.Ledger.IPv6=nil
  if out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,bad);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  if out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  added:=0;r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"{added++}}
  raw:=files.raw
  out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
  want:=0;if deleted{want=1}
  if e!=nil||!out.Restored||!out.Complete||added!=want||files.raw!=raw{t.Fatal(out,e,added)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 }
}

func TestPartialReverseResumeAfterSuccessfulMutation(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"rule","attach","detach","release","cleanup","remove"}{t.Run(kind,func(t *testing.T){
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,x:=expandedPending(t,f,"partial_rules")
  observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{t.Fatal(observed,e)}
  old,next,guard:=origin.Firewall.Before[0],origin.Firewall.After.Final[0],origin.Firewall.After.Temporary[0]
  matches:=func(cmd string,args []string)bool{
   if kind=="rule"{return cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"}
   if len(args)<4{return false}
   switch kind{
   case "attach":return cmd==old.Binary&&args[2]=="-I"&&args[len(args)-1]==old.Name
   case "detach":return cmd==next.Binary&&args[2]=="-D"&&args[len(args)-1]==next.Name
   case "release":return cmd==guard.Binary&&args[2]=="-D"&&args[len(args)-1]==guard.Name
   case "cleanup":return cmd==next.Binary&&args[2]=="-D"&&args[3]==next.Name
   case "remove":return cmd==next.Binary&&args[2]=="-X"&&args[3]==next.Name
   };return false
  }
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  hits:=0;r.after=func(cmd string,args []string){if matches(cmd,args){hits++;panic("reverse interrupted")}}
  func(){defer func(){if recover()!="reverse interrupted"{t.Fatal("expected reverse interruption")}}();_,_=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)}()
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.PartialRemoval.Reverse==nil{t.Fatal(j,e)}
  rows:=j.PartialRemoval.Reverse.Receipts;if len(rows)==0||rows[len(rows)-1].Status!="started"{t.Fatal(rows)}
  got,e:=j.PartialReverseOrigin();if e!=nil||!reflect.DeepEqual(got,origin){t.Fatal(got,e)}
  x,e=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
  r.after=nil;n:=f.k.writes
  if out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,"stale");!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  // Individual cleanup removes several different exact rules. All
  // other operations are single commands and must never repeat.
  r.after=func(cmd string,args []string){if matches(cmd,args){hits++}}
  raw:=files.raw
  out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x)
  want:=1;if kind=="cleanup"{want=len(next.Rules)}
  if e!=nil||!out.Complete||!out.Restored||hits!=want||files.raw!=raw{t.Fatal(out,e,hits,want)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 })}
}

func TestPartialReverseStopsOnRestoredProofFailure(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;f.k.nativeReturnWrong6=true}}
 result,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)
 if !errors.Is(e,control.ErrRecoveryRequired)||result.Committed||result.Complete{t.Fatal(result,e)}
 origin,x:=expandedPending(t,f,"partial_verify")
 observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{t.Fatal(observed,e)}
 // Global marked-route failure also affects the retained device. Entry
 // must refuse it and preserve the forward origin without any writes.
 n:=f.k.writes
 f.k.priorRouteWrong6=true
 blocked,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
 if !errors.Is(e,control.ErrRecoveryRequired)||blocked.Complete||f.k.writes!=n{t.Fatal(blocked,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
 f.k.priorRouteWrong6=false
 // Fail only the removed host marked route, not the retained route.
 // This permits structural restoration but must block guard release.
 rr:=&retirementProofRunner{k:f.k};g.Runner=rr
 rr.onRoute=func(args []string)(string,bool){
  if len(args)==10&&args[0]=="-6"&&args[5]=="2001:db8::10"&&args[9]!="0x0"{return args[3]+" dev ppp0",true}
  return "",false
 }
 out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||!f.k.guarded(){t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"partial_reverse_verify")
 if j.PartialRemoval.Reverse==nil||len(j.PartialRemoval.Reverse.Receipts)!=7{t.Fatal(j)}
 n=f.k.writes
 if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 got,e:=j.PartialReverseOrigin();if e!=nil||!reflect.DeepEqual(got,origin){t.Fatal(got,e)}
 // Repair simulated route evidence only; failed native target stays bad.
 rr.onRoute=nil;raw:=files.raw
 if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Restored||files.raw!=raw{t.Fatal(out,e)}
 assertPartialReverseDone(t,f,prior,*a.Plan)
}

func TestPartialReverseStopsDuringCleanupAndCancellation(t *testing.T){
 for _,cancelled:=range []bool{false,true}{
  ctx,cancel:=context.WithCancel(context.Background())
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{cancel();t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,x:=expandedPending(t,f,"partial_rules")
  observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{cancel();t.Fatal(observed,e)}
  next:=origin.Firewall.After.Final[0];raw:=files.raw
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  r.after=func(cmd string,args []string){
   if cmd==next.Binary&&len(args)>4&&args[2]=="-D"&&args[3]==next.Name{
    r.after=nil
    if cancelled{cancel()}else{files.raw=raw+"<0>Other>192.0.2.99>>WGC3"}
   }
  }
  out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
  cancel()
  if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||cancelled&&!errors.Is(e,context.Canceled){t.Fatal(out,e)}
  j,x:=expandedPending(t,f,"partial_reverse_cleanup")
  rows:=j.PartialRemoval.Reverse.Receipts;if rows[len(rows)-1].Status!="started"{t.Fatal(rows)}
  ctx=context.Background()
  o,e:=(firewall.Driver{Runner:f.k}).Inspect(ctx,next)
  if e!=nil||!o.Exists||o.Attached||o.PrefixLength!=len(next.Rules)-1{t.Fatal(o,e)}
  n:=f.k.writes
  if !cancelled{
   if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  }
  files.raw=raw
  if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);e!=nil||!out.Restored||!out.Complete{t.Fatal(out,e)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 }
}

func TestPartialReverseRefusesForwardOnlyAndPersist(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,overlay)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
  x,e:=control.RecordFingerprint(*a.Record);if e!=nil{t.Fatal(e)}
  gate:=&partialPersistInterrupt{&partialRemovalGate{g:g,c:f.ctl,p:p,expected:a.Record},false}
  func(){defer func(){if recover()!="partial persist interruption"{t.Fatal("expected persist interruption")}}();_,_=f.ctl.PartialRemovalObserved(ctx,g.Runner,gate,x,false)}()
  origin,x:=expandedPending(t,f,"partial_persist")
  n:=f.k.writes
  if v,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);e==nil||v.Plan!=nil||v.EvidenceComplete{t.Fatal(v,e)}
  if out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  // At the equivalent earlier verify boundary the forward-only origin
  // remains ineligible even though the prior record is committed.
  if !overlay{
   origin.Phase="partial_verify"
   if e=f.ctl.Journal.Save(origin);e!=nil{t.Fatal(e)}
   saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(saved,e)}
   x,e=control.RecordFingerprint(*saved);if e!=nil{t.Fatal(e)}
   if v,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);e==nil||v.Plan!=nil||v.EvidenceComplete{t.Fatal(v,e)}
   if out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  }
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 }
}

func TestPartialReverseStopsOnJournalOrCommittedInterference(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"journal","committed"}{t.Run(kind,func(t *testing.T){
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  _,x:=expandedPending(t,f,"partial_rules")
  observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{t.Fatal(observed,e)}
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  var intact,external *control.Record
  writesAtInterference:=-1
  r.after=func(cmd string,args []string){
   if cmd!="ip"||len(args)<3||args[0]!="-4"||args[1]!="rule"||args[2]!="add"{return}
   r.after=nil
   j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="partial_reverse_rules"{t.Fatal(j,e)}
   rows:=j.PartialRemoval.Reverse.Receipts
   if len(rows)!=1||rows[0].Status!="started"{t.Fatal(rows)}
   intact=j
   if kind=="journal"{
    candidate,e:=control.AdvancePartialReverseReceipt(*j,rows[0].Name,"complete");if e!=nil{t.Fatal(e)}
    if e=f.ctl.Journal.Save(candidate);e!=nil{t.Fatal(e)}
    external,e=f.ctl.Journal.Load();if e!=nil||external==nil{t.Fatal(external,e)}
   }else{
    if e=f.store.Save(a.Plan.After,integrationBoot);e!=nil{t.Fatal(e)}
    external=j
   }
   writesAtInterference=f.k.writes
  }
  raw:=files.raw
  out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
  if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||intact==nil||writesAtInterference!=f.k.writes||!f.k.guarded(){t.Fatal(out,e,writesAtInterference,f.k.writes)}
  saved,e:=f.ctl.Journal.Load();if e!=nil||!reflect.DeepEqual(saved,external){t.Fatal("interference was overwritten",saved,e)}
  want:=prior;if kind=="committed"{want=a.Plan.After}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&want){t.Fatal(st,e)}
  oldDigest,e:=control.RecordFingerprint(*intact);if e!=nil{t.Fatal(e)}
  if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,oldDigest);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=writesAtInterference{t.Fatal(out,e)}
  // Restore exact evidence only in the fixture, never by the executor.
  if kind=="journal"{if e=f.ctl.Journal.Save(*intact);e!=nil{t.Fatal(e)}}else{if e=f.store.Save(prior,integrationBoot);e!=nil{t.Fatal(e)}}
  saved,e=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(saved,e)}
  x,e=control.RecordFingerprint(*saved);if e!=nil{t.Fatal(e)}
  duplicate:=0;r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[1]=="rule"&&args[2]=="add"{duplicate++}}
  if out,e=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Restored||duplicate!=0||files.raw!=raw{t.Fatal(out,e,duplicate)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 })}
}

func TestPartialReverseRejectsChangedObservedInitialDeletionSide(t *testing.T){
 ctx:=context.Background()
 for _,deleted:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,deleted}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,x:=expandedPending(t,f,"partial_rules")
  observed,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||observed.Plan==nil{t.Fatal(observed,e)}
  del,e:=origin.PartialRemovalDeletes();if e!=nil||len(del.IPv4)!=1{t.Fatal(del,e)}
  rule:=del.IPv4[0];rows:=f.k.rules["-4"]
  // Both shapes are valid under the original started forward receipt,
  // but only the explicitly observed shape may authorize reverse entry.
  if deleted{rows[rule.Priority]=[]string{"from",rule.Source,"lookup",rule.Table}}else{delete(rows,rule.Priority)}
  n:=f.k.writes
  out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,observed)
  if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n||!f.k.guarded(){t.Fatal(out,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  fresh,e:=g.InspectPartialReverse(ctx,f.ctl,p,x)
  if e!=nil||fresh.Plan==nil||fresh.JournalFingerprint!=observed.JournalFingerprint||reflect.DeepEqual(fresh.Stage,observed.Stage){t.Fatal(fresh,e)}
  raw:=files.raw
  if out,e=g.ExecutePartialReverseObserved(ctx,f.ctl,p,fresh);e!=nil||!out.Restored||!out.Complete||files.raw!=raw{t.Fatal(out,e)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 }
}
