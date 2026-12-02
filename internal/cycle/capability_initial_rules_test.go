package cycle

import (
 "context"
 "fmt"
 "os"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type initialRuleSim struct{
 *initialDetachedDriverSim
 apply *capabilityApplySim
}
func(f *initialRuleSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if n=="ip"&&len(args)>3&&args[1]=="rule"&&(args[2]=="add"||args[2]=="del"){return f.apply.Run(ctx,n,args...)}
 return f.initialDetachedDriverSim.Run(ctx,n,args...)
}
func TestInitialRuleDriverBoundedAndInterrupted(t *testing.T){
 for _,fault:=range []int{0,1,2}{
  for _,after:=range []bool{false,true}{
   if fault==0&&after{continue}
   t.Run(fmt.Sprintf("%d_%t",fault,after),func(t *testing.T){
    j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    x:=&capabilityApplySim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,failAt:fault,failAfter:after}
    g.Runner=&initialRuleSim{&initialDetachedDriverSim{f,s},x}
    run:=func()(bool,error){return g.applyInitialRuleOneLocked(ctx,c,p,d)}
    if _,err=run();err==nil{t.Fatal("premature rules")}
    for i:=0;i<5;i++{if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    for i:=0;i<3;i++{if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    count:=len(j.AfterLedger.IPv6);if count!=2{t.Fatal("expected two rule fixture",count)}
    if done,err:=run();err!=nil||done||x.mutations!=0{t.Fatal("phase entry",done,err)}
    for i:=1;i<=count;i++{
     d=initialDetachedDriverFingerprint(t,c)
     done,err:=run()
     cur,e:=c.Journal.LoadCapability();if e!=nil||cur==nil||len(cur.InitialRules)!=i{t.Fatal(cur,e)}
     if fault==i{
      if err==nil||done||cur.InitialRules[i-1].Status!="started"{t.Fatal("ambiguous effect",cur,err)}
      d=initialDetachedDriverFingerprint(t,c)
      assertInitialInterruptedReview(t,g,c,p,f,d,"rule",fmt.Sprint(j.AfterLedger.IPv6[i-1].Priority),after)
      x.failAt=0
      if done,err=run();err==nil||done||x.mutations!=i{t.Fatal("blind retry")}
      return
     }
     if err!=nil||done!=(i==count)||cur.InitialRules[i-1].Status!="installed"{t.Fatal(cur,done,err)}
    }
    d=initialDetachedDriverFingerprint(t,c)
    if done,err:=run();err!=nil||!done||x.mutations!=count{t.Fatal("completed rules",done,err)}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
    for _,chain:=range j.Firewall.After.Final{for _,raw:=range f.raw{if strings.Contains(raw,"-j "+chain.Name){t.Fatal("final chain attached")}}}
    if !strings.Contains(f.raw[2],"-A FORWARD -j NX4TX")||!strings.Contains(f.raw[3],"-A FORWARD -j NX6TX"){t.Fatal("guards lost")}
   })
  }
 }
}

func TestInitialRuleReceiptsRejectWrongOrder(t *testing.T){
 j,_,_,_,_,_,d,_:=initialGuardedReturnFixture(t,2)
 next,err:=advanceInitialRulePreparation(j,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_rules"},200);if err!=nil{t.Fatal(err)}
 fp,err:=control.CapabilityJournalFingerprint(next);if err!=nil{t.Fatal(err)}
 for _,step:=range []CapabilityJournalStep{{Kind:"rule",Name:fmt.Sprint(j.AfterLedger.IPv6[1].Priority),Status:"started"},{Kind:"rule",Name:fmt.Sprint(j.AfterLedger.IPv6[0].Priority),Status:"installed"},{Kind:"phase",Phase:"capability_initial_return"}}{
  if _,err=advanceInitialRulePreparation(next,fp,step,200);err==nil{t.Fatal("invalid receipt",step)}
 }
}
