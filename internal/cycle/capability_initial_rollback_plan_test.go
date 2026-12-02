package cycle

import (
 "context"
 "fmt"
 "os"
 "reflect"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestInitialRollbackPlanAndDurableAdmission(t *testing.T){
 for fault:=0;fault<=5;fault++{
  for _,after:=range []bool{false,true}{
   if fault==0&&after{continue}
   t.Run(fmt.Sprintf("%d_%t",fault,after),func(t *testing.T){
    j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    x:=&capabilityApplySim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,failAt:fault,failAfter:after}
    g.Runner=&initialAttachmentSim{&initialRuleSim{&initialDetachedDriverSim{f,s},x}}
    for i:=0;i<5;i++{if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    for i:=0;i<3;i++{if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    failed:=false
    for i:=0;i<=len(j.AfterLedger.IPv6);i++{
     _,err=g.applyInitialRuleOneLocked(ctx,c,p,d);d=initialDetachedDriverFingerprint(t,c)
     if err!=nil{failed=true;break}
    }
    if !failed{for i:=0;i<=3;i++{
     _,err=g.attachInitialFinalOneLocked(ctx,c,p,d);d=initialDetachedDriverFingerprint(t,c)
     if err!=nil{failed=true;break}
    }}
    if failed!=(fault>0){t.Fatal("unexpected fault",fault,err)}
    source,err:=c.Journal.LoadCapability();if err!=nil||source==nil{t.Fatal(err)}
    raw:=f.raw
    begin:=func(approve initialRollbackApprover)(control.CapabilityJournal,error){return g.beginInitialRollbackLocked(ctx,c,p,d,approve,10)}
    if _,err=begin(nil);err==nil{t.Fatal("missing approval accepted")}
    if _,err=begin(func(context.Context,initialRollbackPlan)error{return fmt.Errorf("refused")});err==nil{t.Fatal("refusal ignored")}
    if _,err=begin(func(context.Context,initialRollbackPlan)error{f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x2/0x2\n";return nil});err==nil{t.Fatal("scope drift accepted")}
    f.raw=raw
    if initialDetachedDriverFingerprint(t,c)!=d{t.Fatal("journal changed on refusal")}
    var approved initialRollbackPlan
    next,err:=begin(func(_ context.Context,v initialRollbackPlan)error{approved=v;return nil});if err!=nil{t.Fatal(err)}
    want:=[]string{"NX6MA","NX6FA","NX4FA",fmt.Sprint(j.AfterLedger.IPv6[1].Priority),fmt.Sprint(j.AfterLedger.IPv6[0].Priority)}
    n:=5;if fault>0{n=fault-1;if after{n++}}
    want=want[5-n:]
    if len(approved.Steps)!=n{t.Fatal(approved,want)}
    for i,v:=range approved.Steps{
     if v.Name!=want[i]||v.WasInterrupted!=(fault>0&&after&&i==0){t.Fatal(approved,want)}
    }
    if next.Phase!="capability_initial_rollback"||next.InitialRollback==nil||next.InitialRollback.InterruptedPresent!=(fault>0&&after)||next.InitialRollback.SourceDigest!=d{t.Fatal(next)}
    got,err:=next.InitialRollbackSource();if err!=nil||!reflect.DeepEqual(got,*source){t.Fatal("source lost",err)}
    replay,err:=initialRollbackPlanFromJournal(next);if err!=nil||!reflect.DeepEqual(approved,replay){t.Fatal(replay,err)}
    d=initialDetachedDriverFingerprint(t,c)
    if _,err=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d);err==nil{t.Fatal("ordinary observer accepted rollback")}
    if _,err=begin(func(context.Context,initialRollbackPlan)error{return nil});err==nil{t.Fatal("duplicate admission")}
    if f.raw!=raw{t.Fatal("rollback admission changed kernel")}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
    tampered:=next;ev:=*next.InitialRollback;tampered.InitialRollback=&ev
    ev.SourceDigest=strings.Repeat("a",64)
    if err=tampered.Validate();err==nil{t.Fatal("tampered original digest accepted")}
   })
  }
 }
}

func TestInitialRollbackApprovalExpiry(t *testing.T){
 j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
 ctx:=context.Background()
 l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
 f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
 s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
 x:=&capabilityApplySim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
 g.Runner=&initialAttachmentSim{&initialRuleSim{&initialDetachedDriverSim{f,s},x}}
 for i:=0;i<5;i++{if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
 for i:=0;i<3;i++{if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
 for i:=0;i<=len(j.AfterLedger.IPv6);i++{if _,err=g.applyInitialRuleOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
 now:=int64(200)
 g.Clock=func()time.Time{return time.Unix(now,0)}
 if _,err=g.beginInitialRollbackLocked(ctx,c,p,d,func(context.Context,initialRollbackPlan)error{now=211;return nil},10);err==nil{t.Fatal("expired approval accepted")}
 if initialDetachedDriverFingerprint(t,c)!=d{t.Fatal("expired approval changed journal")}
}
