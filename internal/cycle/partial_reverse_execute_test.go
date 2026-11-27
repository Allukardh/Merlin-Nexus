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
