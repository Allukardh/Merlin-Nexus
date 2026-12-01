package cycle

import (
 "context"
 "fmt"
 "os"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type initialNativeReleaseSim struct{
 *capabilityNativeFake
 release *capabilityReleaseSim
}
func(f *initialNativeReleaseSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)==6&&args[0]=="-t"&&args[2]=="-D"&&args[4]=="-j"{return f.release.Run(ctx,n,args...)}
 return f.capabilityNativeFake.Run(ctx,n,args...)
}

func TestInitialNativeReleaseBoundedAndInterrupted(t *testing.T){
 for _,guards:=range []int{1,2}{
  for fail:=0;fail<=guards;fail++{
   for _,after:=range []bool{false,true}{
    if fail==0&&after{continue}
    t.Run(fmt.Sprintf("guards_%d_fail_%d_after_%t",guards,fail,after),func(t *testing.T){
     j,g,p,f,_,c,d,z:=initialGuardedReturnFixture(t,guards)
     ctx:=context.Background()
     l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
     s:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,failDetach:fail,failAfterDetach:after}
     g.Runner=&initialNativeReleaseSim{f,s}
     fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
     reader:=func(_ context.Context,digest,side string)(CapabilityIndependentEvidence,error){
      // Synthetic proof for simulation ONLY, not a live producer.
      return CapabilityIndependentEvidence{JournalFingerprint:digest,ActiveSide:side,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:true},nil
     }
     run:=func()(bool,error){return g.releaseInitialNativeOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
     done,err:=run();if err!=nil||done||s.detaches!=0{t.Fatal("phase entry",done,err)}
     for i:=1;i<=guards;i++{
      d=initialDetachedDriverFingerprint(t,c)
      done,err=run()
      cur,e:=c.Journal.LoadCapability();if e!=nil||cur==nil{t.Fatal(e)}
      if cur.NativeReturnIntent!=z||len(cur.Releases)!=i||s.detaches!=i{t.Fatal(cur,s.detaches)}
      if fail==i{
       if err==nil||done||cur.Releases[i-1].Status!="started"{t.Fatal("ambiguous release",cur,err)}
       d=initialDetachedDriverFingerprint(t,c)
       s.failDetach=0
       if done,err=run();err==nil||done||s.detaches!=i{t.Fatal("blind release retry")}
       return
      }
      if err!=nil||done!=(i==guards)||cur.Releases[i-1].Status!="detached"{t.Fatal(cur,done,err)}
     }
     d=initialDetachedDriverFingerprint(t,c)
     if done,err=run();err!=nil||!done||s.detaches!=guards{t.Fatal("completed release",done,err)}
     if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
    })
   }
  }
 }
}

func TestInitialNativeReleaseRequiresEvidenceForStartedReceipt(t *testing.T){
 for _,name:=range []string{"missing","wrong_binding","unsafe","wan6_drift","after_effect"}{
  t.Run(name,func(t *testing.T){
   j,g,p,f,_,c,d,z:=initialGuardedReturnFixture(t,2)
   ctx:=context.Background()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   s:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
   g.Runner=&initialNativeReleaseSim{f,s}
   fp,err:=p.Fingerprint();if err!=nil{t.Fatal(err)}
   reader:=func(_ context.Context,digest,side string)(CapabilityIndependentEvidence,error){
    v:=CapabilityIndependentEvidence{JournalFingerprint:digest,ActiveSide:side,BootID:j.Identity.BootID,IntentFingerprint:z,ProfileFingerprint:fp,ObservedUnix:200,ScopeComplete:true,PathSafe:true}
    cur,e:=c.Journal.LoadCapability();if e!=nil{return v,e}
    if len(cur.Releases)>0{
     if name=="after_effect"{if cur.Releases[0].Status=="detached"{v.PathSafe=false};return v,nil}
     switch name{
     case "missing":return v,fmt.Errorf("no fresh receipt")
     case "wrong_binding":v.JournalFingerprint=d
     case "unsafe":v.PathSafe=false
     case "wan6_drift":f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
     }
    }
    return v,nil
   }
   run:=func()(bool,error){return g.releaseInitialNativeOneLocked(ctx,c,p,d,z,"1.1.1.1","2606:4700:4700::1111",reader,10)}
   if _,err=run();err!=nil{t.Fatal(err)}
   d=initialDetachedDriverFingerprint(t,c)
   if done,err:=run();err==nil||done{t.Fatal("unsafe proof accepted")}
   want:=0;if name=="after_effect"{want=1}
   if s.detaches!=want{t.Fatal("unexpected detach",s.detaches)}
   cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Releases)!=1{t.Fatal(cur,err)}
   status:="started";if want==1{status="detached"}
   if cur.Releases[0].Status!=status{t.Fatal(cur.Releases)}
  })
 }
}

func TestInitialNativeReleaseIntentImmutable(t *testing.T){
 j,_,_,_,_,_,d,z:=initialGuardedReturnFixture(t,1)
 phase:=CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_return"}
 next,err:=advanceInitialNativeReturn(j,d,z,phase,200);if err!=nil{t.Fatal(err)}
 fp,err:=control.CapabilityJournalFingerprint(next);if err!=nil{t.Fatal(err)}
 for _,step:=range []CapabilityJournalStep{{Kind:"release",Name:"NX6TX",Status:"started"},{Kind:"release",Name:"NX4TX",Status:"detached"},{Kind:"cleanup",Name:"NX4FA",Status:"started"}}{
  if _,err=advanceInitialNativeReturn(next,fp,z,step,200);err==nil{t.Fatal("invalid return step",step)}
 }
 if _,err=advanceInitialNativeReturn(next,fp,"wrong",CapabilityJournalStep{Kind:"release",Name:"NX4TX",Status:"started"},200);err==nil{t.Fatal("changed return intent accepted")}
}
