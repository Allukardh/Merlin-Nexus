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
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

func TestInitialRollbackPlanAndDurableAdmission(t *testing.T){
 for fault:=0;fault<=5;fault++{
  for _,after:=range []bool{false,true}{
   if fault==0&&after{continue}
   t.Run(fmt.Sprintf("%d_%t",fault,after),func(t *testing.T){
    j,g,p,f,files,c,d:=initialNativeScopeFixture(t)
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
    // Exercise actual bounded reverse operations, including a fresh
    // reverse interruption in each nonempty original fault scenario.
    g.Runner=&initialRollbackSim{g.Runner,x}
    x.failAt=0
    if n>0{
     if _,err=advanceInitialNativeReturn(next,d,strings.Repeat("a",64),CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_return"},200);err==nil{t.Fatal("incomplete rollback admitted to return")}
    }
    baseline:=x.mutations
    if n>0{x.failAt=baseline+1;x.failAfter=after}
    run:=func(approve initialRollbackRemovalApprover)(bool,error){return g.rollbackInitialOneLocked(ctx,c,p,d,approve,10)}
    accept:=func(_ context.Context,v initialRollbackRemovalApproval)error{
     if v.JournalFingerprint!=d||v.CaptureDigest==""{t.Fatal("approval not bound")}
     return nil
    }
    if _,err=run(nil);err==nil{t.Fatal("missing reverse approval")}
    if n>0{
     if _,err=run(func(context.Context,initialRollbackRemovalApproval)error{return fmt.Errorf("refused")});err==nil||x.mutations!=baseline{t.Fatal("reverse refusal ignored")}
     if done,err:=run(accept);err==nil||done{t.Fatal("reverse interruption lost",done,err)}
     d=initialDetachedDriverFingerprint(t,c)
     x.failAt=0
     beforeRetry:=x.mutations
     if _,err=run(func(context.Context,initialRollbackRemovalApproval)error{return fmt.Errorf("refused recovery")});err==nil||x.mutations!=beforeRetry{t.Fatal("reverse recovery refusal ignored")}
    }
    for i:=0;i<n;i++{
     done,err:=run(accept);if err!=nil||done!=(i==n-1){t.Fatal("reverse",i,done,err)}
     d=initialDetachedDriverFingerprint(t,c)
    }
    if done,err:=run(accept);err!=nil||!done{t.Fatal("complete reverse",done,err)}
    k,err:=g.inspectInitialRollbackLocked(ctx,c,p,d);if err!=nil||len(k.Kernel.Ledger.IPv6)!=0||len(k.Kernel.Active.IPv4)!=0||len(k.Kernel.Active.IPv6)!=0||len(k.Kernel.Active.Mark6)!=0{t.Fatal("residual effects",k,err)}
    cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.InitialRollback.Removals)!=n{t.Fatal(cur,err)}
    original,err:=cur.InitialRollbackSource();if err!=nil||!reflect.DeepEqual(original,*source){t.Fatal("original receipts changed",err)}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
    // Return entry must never infer authorization from completed rollback.
    z:=initialReturnZeroIntentFixture(t,f,files)
    rel:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
    clean:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,chains:all}
    g.Runner=&initialReturnCleanupSim{&initialNativeReleaseSim{f,rel},clean}
    fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
    safe:=false
    reader:=func(_ context.Context,digest,side string)(CapabilityIndependentEvidence,error){
     return CapabilityIndependentEvidence{JournalFingerprint:digest,ActiveSide:side,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:safe},nil
    }
    release:=func()(bool,error){return g.releaseInitialNativeOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
    cleanup:=func()(bool,error){return g.cleanupInitialNativeReturnOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
    if _,err=release();err==nil||initialDetachedDriverFingerprint(t,c)!=d{t.Fatal("unsafe return admitted")}
    safe=true
    wan6:=f.values["ip -6 route show table main"]
    f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
    if _,err=release();err==nil||initialDetachedDriverFingerprint(t,c)!=d{t.Fatal("missing WAN6 admitted")}
    f.values["ip -6 route show table main"]=wan6
    checkHistory:=func(){
     t.Helper()
     v,e:=c.Journal.LoadCapability();if e!=nil||v==nil{t.Fatal(e)}
     got,e:=v.InitialRollbackSource();if e!=nil||!reflect.DeepEqual(got,*source)||!reflect.DeepEqual(v.InitialRollback,cur.InitialRollback){t.Fatal("return lost history",e)}
    }
    for i:=0;i<=2;i++{
     done,e:=release();if e!=nil||done!=(i==2){t.Fatal("return",i,done,e)}
     d=initialDetachedDriverFingerprint(t,c);checkHistory()
    }
    for i:=0;i<=5;i++{
     done,e:=cleanup();if e!=nil||done!=(i==5){t.Fatal("cleanup",i,done,e)}
     d=initialDetachedDriverFingerprint(t,c);checkHistory()
    }
    if e:=g.clearInitialNativeReturnLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10,nil);e!=nil{t.Fatal(e)}
    for _,path:=range []string{g.Store.Path,c.Journal.Path}{if _,e:=os.Lstat(path);!os.IsNotExist(e){t.Fatal("residual file",path,e)}}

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

// Route reverse effects to the same exact-effect simulator.
type initialRollbackSim struct{
 systemio.Runner
 apply *capabilityApplySim
}
func(f *initialRollbackSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)>3&&args[2]=="-D"{return f.apply.Run(ctx,n,args...)}
 return f.Runner.Run(ctx,n,args...)
}
