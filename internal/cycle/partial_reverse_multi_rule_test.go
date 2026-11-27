package cycle

import (
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// The fixture performs only simulated operations. In particular, the
// binding must not restore the entire family when two rules are absent.
func TestPartialReverseMultiRuleBinding(t *testing.T){exercisePartialReverseMultiRule(t,false,false)}
func TestPartialReverseMultiRuleExecution(t *testing.T){exercisePartialReverseMultiRule(t,true,false)}
func TestManualPartialReverseMultiRuleExecution(t *testing.T){exercisePartialReverseMultiRule(t,true,true)}
func exercisePartialReverseMultiRule(t *testing.T,execute,manual bool){
 t.Helper()
 ctx:=context.Background()
 const third="<1>Third>192.0.2.12>>WGC1"
 const fourth="<1>Fourth>192.0.2.13>>WGC3"
 for _,wan:=range []bool{false,true}{
  name:="shared_tunnel";if wan{name="shared_wan"}
  t.Run(name,func(t *testing.T){
   f,files,g,p:=cleanBootstrapFixture(t)
   f.k.extraHosts=true;f.k.thirdTunnel=true
   files.raw=firstHost+secondHost+third+fourth
   f.k.nativeBase["192.0.2.12"]="wgc1";f.k.nativeBase["192.0.2.13"]="wgc3"
   s:=intentSample(t,f,p,1000)
   i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
   v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
   prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(prior,e)}
   f.k.lost=true;f.k.allTunnelsLost=wan
   s=intentSample(t,f,p,1300);cur:=discovery.Read(ctx,f.k,files,1300)
   audit:=preflight.Audit(ctx,f.k,cur,prior.Kernel.Ledger,prior.Kernel.Chains);if !audit.Ready{t.Fatal(audit.Issues)}
   q,e:=Prepare(p,integrationBoot,prior,s,cur,audit.LAN,1300);if e!=nil||q.Action!="switch"{t.Fatal(q,e)}
   o:=&observer.Observer{Runner:f.k,Files:files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:g.Target4,Target6:g.Target6}
   req,e:=q.Request();if e!=nil{t.Fatal(e)}
   result,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req);if e!=nil||!result.Committed{t.Fatal(result,e)}
   prior,e=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(prior,e)}
   f.k.lost=false;f.k.allTunnelsLost=false
   // Native selection is changed only by the fixture.
   files.raw="<0>Online>192.0.2.10>>WGC1"+secondHost+"<0>Third>192.0.2.12>>WGC1"+fourth
   delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.12")
   raw:=files.raw;f.k.now=1900
   a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
   if a.Plan.Scope.Mode!=RetirementRestorable||len(a.Plan.Delete.IPv4)!=2||len(a.Plan.Delete.IPv6)!=0{t.Fatal(a.Plan)}
   r:=&abortMutationRunner{k:f.k};g.Runner=r
   hits:=0
   r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{hits++;if hits==2{panic("second deletion")}}}
   func(){defer func(){if recover()!="second deletion"{t.Fatal("expected second deletion interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
   g.Runner=f.k
   origin,x:=expandedPending(t,f,"partial_rules")
   if len(origin.PartialRemoval.Rules)!=2||origin.PartialRemoval.Rules[0].Status!="deleted"||origin.PartialRemoval.Rules[1].Status!="started"{t.Fatal(origin)}
   advisory,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||advisory.Plan==nil{t.Fatal(advisory,e)}
   if execute{
    // Run the actual internal executor from the same interrupted origin.
    // The callback checks each individual addition before the next one.
    del,e:=origin.PartialRemovalDeletes();if e!=nil{t.Fatal(e)}
    adds:=0
    r.after=func(cmd string,args []string){
     if cmd!="ip"||len(args)<3||args[1]!="rule"{return}
     // Full-scope audits intentionally read both rule families.
     if args[2]=="show"{return}
     if args[2]!="add"||args[0]!="-4"||adds>=len(del.IPv4){t.Fatal("unexpected reverse rule mutation",args)}
     got,e:=kernelrules.ParseReserved(kernelrules.V4,mustRuleRead(t,f,"-4"));if e!=nil{t.Fatal(e)}
     adds++
     if len(got)!=len(origin.After.IPv4)+adds{t.Fatal("nonincremental restoration",got)}
     present:=map[kernelrules.Rule]bool{};for _,v:=range got{present[v]=true}
     for _,v:=range origin.After.IPv4{if !present[v]{t.Fatal("retained rule missing",v)}}
     for i,v:=range del.IPv4{if present[v]!=(i<adds){t.Fatal("noncanonical restoration order",v)}}
     shared,e:=kernelrules.ParseReserved(kernelrules.V6,mustRuleRead(t,f,"-6"));if e!=nil||!reflect.DeepEqual(shared,origin.Before.IPv6){t.Fatal("shared mark changed",shared,e)}
     if !f.k.guarded(){t.Fatal("guards released during restoration")}
    }
    g.Runner=r
    if manual{
     obs,wire:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseStart)
     if !reflect.DeepEqual(wire.Pending.Reverse,&advisory){t.Fatal("wire changed multi-rule proof")}
     // Interrupt after exactly the first restore; preserve the callback
     // that checks incremental restoration across the subsequent resume.
     check:=r.after
     r.after=func(cmd string,args []string){
      check(cmd,args)
      if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"&&adds==1{panic("manual first restore")}
     }
     func(){defer func(){if recover()!="manual first restore"{t.Fatal("expected interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,obs.Evidence,obs.Fingerprint)}()
     r.after=check
     n:=f.k.writes
     if out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,obs.Evidence,obs.Fingerprint);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
     obs,_=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseResume)
     out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseResume,obs.Evidence,obs.Fingerprint)
     if e!=nil||!out.Complete||out.Reverse==nil||!out.Reverse.Restored||out.Forward!=nil||adds!=len(del.IPv4)||files.raw!=raw{t.Fatal(out,e,adds)}
    }else{
     out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,advisory)
     if e!=nil||!out.Complete||!out.Restored||adds!=len(del.IPv4)||files.raw!=raw{t.Fatal(out,e,adds)}
    }
    assertPartialReverseDone(t,f,*prior,*a.Plan)
    return
   }
   digest,e:=runtime.Digest(*prior);if e!=nil{t.Fatal(e)}
   reverse,e:=control.NewPartialReverseRecord(origin,digest,advisory.Stage);if e!=nil{t.Fatal(e)}
   if !reflect.DeepEqual(advisory.Stage.Plan.Ledger,origin.After){t.Fatal("both removed rules must be absent")}
   del,e:=origin.PartialRemovalDeletes();if e!=nil{t.Fatal(e)}
   for k,want:=range del.IPv4{
    step:=reverse.PartialRemoval.Reverse.Plan.Steps[k]
    reverse,e=control.AdvancePartialReverseReceipt(reverse,step.Kind+"/"+step.Name,"started");if e!=nil{t.Fatal(e)}
    if e=f.ctl.Journal.Save(reverse);e!=nil{t.Fatal(e)}
    saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(saved,e)}
    reverse=*saved
    before,e:=control.InspectPendingPartialReverseStage(ctx,f.k,reverse);if e!=nil{t.Fatal(e)}
    n:=f.k.writes
    bound,e:=control.BindPartialReverseOperation(reverse,before)
    if e!=nil||bound.Rule==nil||*bound.Rule!=want||bound.AlreadyApplied||len(bound.RuleAfter)!=len(bound.RuleBefore)+1||f.k.writes!=n{t.Fatal(bound,e)}
    // Restore only this single missing rule inside the simulator.
    if e=kernelrules.Reconcile(ctx,f.k,want.Family,bound.RuleBefore,bound.RuleAfter);e!=nil{t.Fatal(e)}
    after,e:=control.InspectPendingPartialReverseStage(ctx,f.k,reverse);if e!=nil{t.Fatal(e)}
    if !reflect.DeepEqual(after.Plan.Ledger.IPv4,bound.RuleAfter)||!reflect.DeepEqual(after.Plan.Ledger.IPv6,origin.Before.IPv6){t.Fatal(after)}
    again,e:=control.BindPartialReverseOperation(reverse,after);if e!=nil||!again.AlreadyApplied||!reflect.DeepEqual(again.RuleAfter,again.RuleBefore){t.Fatal(again,e)}
    reverse,e=control.AdvancePartialReverseReceipt(reverse,step.Kind+"/"+step.Name,"complete");if e!=nil{t.Fatal(e)}
    if e=f.ctl.Journal.Save(reverse);e!=nil{t.Fatal(e)}
   }
   if reverse.Phase!="partial_reverse_swap"{t.Fatal(reverse.Phase)}
   if e=origin.Before.Verify(mustRuleRead(t,f,"-4"),mustRuleRead(t,f,"-6"));e!=nil{t.Fatal(e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
   if files.raw!=raw||!f.k.guarded(){t.Fatal("native intent changed or guard lost")}
   if !reflect.DeepEqual(f.k.nativeBase,a.Plan.After.Preferred){t.Fatal("native base changed")}
  })
 }
}
