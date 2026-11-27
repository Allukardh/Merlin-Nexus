package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestPartialReverseContractActualPending(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,overlay)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  // Reach the actual prior-side persist boundary without saving desired.
  x,e:=control.RecordFingerprint(*v.Record);if e!=nil{t.Fatal(e)}
  gate:=&partialPersistInterrupt{&partialRemovalGate{g:g,c:f.ctl,p:p,expected:v.Record},false}
  func(){defer func(){if recover()!="partial persist interruption"{t.Fatal("expected persist interruption")}}();_,_=f.ctl.PartialRemovalObserved(ctx,g.Runner,gate,x,false)}()
  j,_:=expandedPending(t,f,"partial_persist")
  digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
  n:=f.k.writes
  // Even a prior-side persist interruption is deliberately ineligible.
  if _,e=control.PlanPartialReverse(j,digest);e==nil{t.Fatal("persist phase accepted")}
  // Counterfactual earlier phase with the exact same physical shape:
  // forward verify has all deletions completed, no persist receipt.
  // Do not modify the durable journal.
  origin:=j;origin.Phase="partial_verify"
  plan,e:=control.PlanPartialReverse(origin,digest)
  if !overlay{if e==nil{t.Fatal("forward-only reverse accepted")};continue}
  if e!=nil||plan.ApplyEnabled||plan.PriorDigest!=digest||len(plan.Steps)!=16{t.Fatal(plan,e)}
  if _,e=control.InspectPartialRemovalStage(ctx,f.k,origin);e!=nil{t.Fatal(e)}
  if _,e=control.PlanPartialReverse(origin,origin.Identity.AfterDigest);e==nil{t.Fatal("desired side accepted")}
  if _,e=control.PlanPartialReverse(origin,"");e==nil{t.Fatal("absent state accepted")}
  want:=[]string{"restore_rule","attach_prior","detach_desired","attach_prior","detach_desired","attach_prior","detach_desired","prove_restored","release_guard","release_guard","remove_desired","remove_desired","remove_desired","remove_guard","remove_guard","prove_final"}
  rows:=[]control.StageEvidence{}
  for i,s:=range plan.Steps{
   if s.Kind!=want[i]{t.Fatal(i,s)}
   rows=append(rows,control.StageEvidence{Name:s.Kind+"/"+s.Name,Status:"started"})
   if e=control.ValidatePartialReverseReceipts(origin,digest,plan,rows);e!=nil{t.Fatal(i,e)}
   rows[i].Status="complete"
   if e=control.ValidatePartialReverseReceipts(origin,digest,plan,rows);e!=nil{t.Fatal(i,e)}
  }
  bad:=append([]control.StageEvidence(nil),rows...);bad[0].Status="started"
  if e=control.ValidatePartialReverseReceipts(origin,digest,plan,bad);e==nil{t.Fatal("nonfinal started accepted")}
  bad=append([]control.StageEvidence(nil),rows...);bad[1],bad[2]=bad[2],bad[1]
  if e=control.ValidatePartialReverseReceipts(origin,digest,plan,bad);e==nil{t.Fatal("detach before attach accepted")}
  bad=append([]control.StageEvidence(nil),rows...);bad[7].Name="release_guard/NX4TX"
  if e=control.ValidatePartialReverseReceipts(origin,digest,plan,bad);e==nil{t.Fatal("release before proof accepted")}
  tampered:=plan;tampered.ApplyEnabled=true
  if e=control.ValidatePartialReverseReceipts(origin,digest,tampered,nil);e==nil{t.Fatal("apply flag accepted")}
  tampered=plan;tampered.OriginFingerprint="different"
  if e=control.ValidatePartialReverseReceipts(origin,digest,tampered,nil);e==nil{t.Fatal("different origin accepted")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
  if f.k.writes!=n{t.Fatal("reverse contract mutated kernel")}
 }
}

func TestPartialReverseContractInterruptedRule(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{panic("reverse origin")}}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)}()
 j,_:=expandedPending(t,f,"partial_rules")
 if len(j.PartialRemoval.Rules)!=1||j.PartialRemoval.Rules[0].Status!="started"{t.Fatal(j)}
 digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
 plan,e:=control.PlanPartialReverse(j,digest);if e!=nil||plan.Steps[0].Kind!="restore_rule"{t.Fatal(plan,e)}
 if _,e=control.InspectPartialRemovalStage(ctx,f.k,j);e!=nil{t.Fatal(e)}
 // Planning alone must not expose a reverse execution route.
 n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal(e)}
}
