package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type reverseOriginRunner struct{k *fullKernel;deleted bool}
func(r reverseOriginRunner)Run(ctx context.Context,cmd string,args ...string)(string,error){
 hit:=cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"
 if hit&&!r.deleted{panic("reverse origin")}
 v,e:=r.k.Run(ctx,cmd,args...)
 if hit&&e==nil{panic("reverse origin")}
 return v,e
}

func TestPartialReverseDurableOriginAndReceiptPhases(t *testing.T){
 ctx:=context.Background()
 for _,deleted:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,true)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  g.Runner=reverseOriginRunner{f.k,deleted}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)}()
  g.Runner=f.k
  origin,x:=expandedPending(t,f,"partial_rules")
  digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
  i,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||i.Plan==nil{t.Fatal(i,e)}
  rev,e:=control.NewPartialReverseRecord(origin,digest,i.Stage);if e!=nil{t.Fatal(e)}
  if rev.Phase!="partial_reverse_rules"||rev.PartialRemoval.Reverse.Plan.OriginFingerprint!=x{t.Fatal(rev)}
  bad:=copyRetirementJournal(t,rev);bad.Phase="partial_rules";if e=bad.Validate();e==nil{t.Fatal("forward phase accepted reverse")}
  bad=copyRetirementJournal(t,rev);bad.PartialRemoval.Reverse.OriginUpdatedUnix++;if e=bad.Validate();e==nil{t.Fatal("changed origin accepted")}
  bad=copyRetirementJournal(t,rev);bad.Phase="partial_reverse_release";if e=bad.Validate();e==nil{t.Fatal("premature release accepted")}
  bad=copyRetirementJournal(t,rev);bad.PartialRemoval.Reverse.InitialLedger.IPv6=nil;if e=bad.Validate();e==nil{t.Fatal("missing retained initial rule accepted")}
  if e=f.ctl.Journal.Save(rev);e!=nil{t.Fatal(e)}
  saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(saved,e)}
  got,e:=saved.PartialReverseOrigin();if e!=nil||!reflect.DeepEqual(got,origin){t.Fatal(got,e)}
  sx,e:=control.RecordFingerprint(*saved);if e!=nil{t.Fatal(e)}
  n:=f.k.writes
  if _,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,sx);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("forward consumed reverse journal",e)}
  if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary recovery consumed reverse journal",e)}
  if _,e=control.InspectPendingPartialReverseStage(ctx,f.k,*saved);e!=nil{t.Fatal(e)}
  del,e:=origin.PartialRemovalDeletes();if e!=nil||len(del.IPv4)!=1{t.Fatal(del,e)}
  rule:=del.IPv4[0];rows:=f.k.rules["-4"]
  old,exists:=rows[rule.Priority];if exists==deleted{t.Fatal("incorrect initial fixture")}
  if exists{delete(rows,rule.Priority)}else{rows[rule.Priority]=[]string{"from",rule.Source,"lookup",rule.Table}}
  if _,e=control.InspectPendingPartialReverseStage(ctx,f.k,*saved);e==nil{t.Fatal("unattempted initial rule change accepted")}
  if exists{rows[rule.Priority]=old}else{delete(rows,rule.Priority)}
  // The same started restoration must be a no-op when the interrupted
  // forward deletion never happened, and exactly one addition otherwise.
  first:=saved.PartialRemoval.Reverse.Plan.Steps[0]
  started,e:=control.AdvancePartialReverseReceipt(*saved,first.Kind+"/"+first.Name,"started");if e!=nil{t.Fatal(e)}
  stage,e:=control.InspectPendingPartialReverseStage(ctx,f.k,started);if e!=nil{t.Fatal(e)}
  bound,e:=control.BindPartialReverseOperation(started,stage);if e!=nil||bound.Rule==nil||*bound.Rule!=rule||bound.AlreadyApplied==deleted||f.k.writes!=n{t.Fatal(bound,e)}
  want:=0;if deleted{want=1}
  if len(bound.RuleAfter)-len(bound.RuleBefore)!=want||!reflect.DeepEqual(bound.RuleAfter,origin.Before.IPv4){t.Fatal(bound)}
  if len(bound.RuleAfter)>0{bound.RuleAfter[0].Priority++}
  if !reflect.DeepEqual(stage.Plan.Ledger.IPv4,started.PartialRemoval.Reverse.InitialLedger.IPv4){t.Fatal("bound operation aliases observation")}
  candidate:=*saved
  for _,step:=range candidate.PartialRemoval.Reverse.Plan.Steps{
   name:=step.Kind+"/"+step.Name
   if _,e=control.AdvancePartialReverseReceipt(candidate,name,"complete");e==nil{t.Fatal("unstarted completion accepted")}
   next,e:=control.AdvancePartialReverseReceipt(candidate,name,"started");if e!=nil{t.Fatal(e)}
   if _,e=control.AdvancePartialReverseReceipt(next,name,"started");e==nil{t.Fatal("duplicate start accepted")}
   candidate,e=control.AdvancePartialReverseReceipt(next,name,"complete");if e!=nil{t.Fatal(e)}
  }
  if candidate.Phase!="partial_reverse_done"||saved.Phase!="partial_reverse_rules"||len(saved.PartialRemoval.Reverse.Receipts)!=0{t.Fatal("receipt progression aliases original")}
  if _,e=control.AdvancePartialReverseReceipt(candidate,"extra","started");e==nil{t.Fatal("extra receipt accepted")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 }
}
