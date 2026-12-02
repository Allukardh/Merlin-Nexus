package cycle

import (
 "context"
 "fmt"
 "os"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type initialReturnCleanupSim struct{
 *initialNativeReleaseSim
 cleanup *capabilityCleanupSim
}
func(f *initialReturnCleanupSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)>=4&&args[0]=="-t"&&(args[2]=="-D"||args[2]=="-X")&&args[3]!="FORWARD"{return f.cleanup.Run(ctx,n,args...)}
 return f.initialNativeReleaseSim.Run(ctx,n,args...)
}

func TestInitialNativeReturnCleanupAndClear(t *testing.T){
 for _,guards:=range []int{1,2}{
  for _,fault:=range []string{"none","before_delete","after_delete","unsafe","recreated","clear_drift","before_remove","after_remove"}{
   t.Run(fmt.Sprintf("%d_%s",guards,fault),func(t *testing.T){
    j,g,p,f,_,c,d,z:=initialGuardedReturnFixture(t,guards)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    s:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
    x:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,chains:all}
    g.Runner=&initialReturnCleanupSim{&initialNativeReleaseSim{f,s},x}
    fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
    safe:=true
    reader:=func(_ context.Context,digest,side string)(CapabilityIndependentEvidence,error){
     return CapabilityIndependentEvidence{JournalFingerprint:digest,ActiveSide:side,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:safe},nil
    }
    release:=func()(bool,error){return g.releaseInitialNativeOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
    cleanup:=func()(bool,error){return g.cleanupInitialNativeReturnOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
    clear:=func(checkpoint func(string)error)error{return g.clearInitialNativeReturnLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10,checkpoint)}
    if _,err=cleanup();err==nil{t.Fatal("premature cleanup")}
    for i:=0;i<=guards;i++{
     done,err:=release();if err!=nil||done!=(i==guards){t.Fatal(done,err)}
     d=initialDetachedDriverFingerprint(t,c)
    }
    if err=clear(nil);err==nil{t.Fatal("premature clear")}
    if done,err:=cleanup();err!=nil||done||x.mutations!=0{t.Fatal("phase entry",done,err)}
    d=initialDetachedDriverFingerprint(t,c)
    if _,err=release();err==nil{t.Fatal("release after cleanup")}
    if fault=="unsafe"{safe=false;if _,err=cleanup();err==nil||x.mutations!=0{t.Fatal("unsafe cleanup")};safe=true}
    if fault=="before_delete"||fault=="after_delete"{
     x.failAt=1;x.failAfter=fault=="after_delete"
     if done,err:=cleanup();err==nil||done{t.Fatal("fault not retained")}
     d=initialDetachedDriverFingerprint(t,c)
     cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Cleanup)!=1||cur.Cleanup[0].Status!="started"{t.Fatal(cur,err)}
     x.failAt=0
    }
    for i:=0;i<5;i++{
     done,err:=cleanup();if err!=nil||done!=(i==4){t.Fatal(i,done,err)}
     d=initialDetachedDriverFingerprint(t,c)
    }
    cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Guards)!=guards||len(cur.Releases)!=guards||len(cur.Cleanup)!=5||cur.NativeReturnIntent!=z{t.Fatal(cur,err)}
    if fault=="recreated"{
     capabilityRemoveFixtureChain(f.capabilityKernelFake,all[0],true,0)
     if err=clear(nil);err==nil{t.Fatal("recreated chain accepted")}
     if _,err=os.Lstat(c.Journal.Path);err!=nil{t.Fatal("journal lost")}
     return
    }
    err=clear(func(at string)error{
     if fault==at{return fmt.Errorf("injected unlink interruption")}
     if fault=="clear_drift"&&at=="before_remove"{f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x2/0x2\n"}
     return nil
    })
    if fault=="clear_drift"||fault=="before_remove"{if err==nil{t.Fatal("clear should fail")};if _,err=os.Lstat(c.Journal.Path);err!=nil{t.Fatal("journal lost")};return}
    if (fault=="after_remove")!=(err!=nil){t.Fatal("unexpected clear outcome",err)}
    for _,path:=range []string{g.Store.Path,c.Journal.Path}{if _,err=os.Lstat(path);!os.IsNotExist(err){t.Fatal("unexpected state",path,err)}}
    if err=clear(nil);err==nil{t.Fatal("blind clear")}
   })
  }
 }
}

func TestInitialNativeReturnCleanupReceiptRefusal(t *testing.T){
 j,_,_,_,_,_,d,z:=initialGuardedReturnFixture(t,2)
 next,err:=advanceInitialNativeReturn(j,d,z,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_return"},200);if err!=nil{t.Fatal(err)}
 fp,err:=control.CapabilityJournalFingerprint(next);if err!=nil{t.Fatal(err)}
 for _,step:=range []CapabilityJournalStep{{Kind:"phase",Phase:"capability_initial_return_cleanup"},{Kind:"cleanup",Name:"NX4FA",Status:"started"}}{
  if _,err=advanceInitialNativeReturn(next,fp,z,step,200);err==nil{t.Fatal("cleanup before release",step)}
 }
}
