package cycle

import (
 "context"
 "fmt"
 "os"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type initialCancelSim struct{
 *initialDetachedDriverSim
 cleanup *capabilityCleanupSim
}
func(f *initialCancelSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)>=3&&args[0]=="-t"&&(args[2]=="-D"||args[2]=="-X"){return f.cleanup.Run(ctx,n,args...)}
 return f.initialDetachedDriverSim.Run(ctx,n,args...)
}

func TestInitialDetachedCancellationAllConfirmedPrefixes(t *testing.T){
 for count:=0;count<=5;count++{
  t.Run(fmt.Sprint(count),func(t *testing.T){
   j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
   ctx:=context.Background()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
   all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
   x:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,chains:all}
   g.Runner=&initialCancelSim{&initialDetachedDriverSim{f,s},x}
   total:=0
   for i:=0;i<count;i++{
    if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
    d=initialDetachedDriverFingerprint(t,c)
    total+=1+len(all[i].Rules)
   }
   g.Clock=func()time.Time{return time.Unix(1000,0)}
   done,err:=g.cancelInitialDetachedOneLocked(ctx,c,p,d)
   if err!=nil||done!=(count==0)||x.mutations!=0{t.Fatal(done,err)}
   for i:=0;i<count;i++{
    d=initialDetachedDriverFingerprint(t,c)
    done,err=g.cancelInitialDetachedOneLocked(ctx,c,p,d)
    if err!=nil||done!=(i==count-1){t.Fatal(i,done,err)}
   }
   d=initialDetachedDriverFingerprint(t,c)
   if done,err=g.cancelInitialDetachedOneLocked(ctx,c,p,d);err!=nil||!done||x.mutations!=total{t.Fatal(done,err,x.mutations,total)}
   if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err==nil{t.Fatal("guard after cancellation")}
   if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err==nil{t.Fatal("stage after cancellation")}
   cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Cleanup)!=count||cur.Phase!="capability_initial_cancel"{t.Fatal(cur,err)}
   for _,v:=range cur.Cleanup{if v.Status!="deleted"{t.Fatal(v)}}
   if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
   if _,err=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
  })
 }
}
func TestInitialDetachedCancellationResumesExactPrefix(t *testing.T){
 for _,after:=range []bool{false,true}{
  for _,atEnd:=range []bool{false,true}{
   t.Run(fmt.Sprintf("after_%t_end_%t",after,atEnd),func(t *testing.T){
    j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    chain:=j.Firewall.After.Final[0]
    at:=1;if atEnd{at=len(chain.Rules)+1}
    x:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,chains:[]firewall.Chain{chain},failAt:at,failAfter:after}
    g.Runner=&initialCancelSim{&initialDetachedDriverSim{f,s},x}
    if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
    d=initialDetachedDriverFingerprint(t,c)
    if _,err=g.cancelInitialDetachedOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)}
    d=initialDetachedDriverFingerprint(t,c)
    if done,err:=g.cancelInitialDetachedOneLocked(ctx,c,p,d);err==nil||done||x.mutations!=at{t.Fatal("fault not retained",done,err)}
    cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Cleanup)!=1||cur.Cleanup[0].Status!="started"{t.Fatal(cur,err)}
    x.failAt=0
    d=initialDetachedDriverFingerprint(t,c)
    if done,err:=g.cancelInitialDetachedOneLocked(ctx,c,p,d);err!=nil||!done{t.Fatal("exact owned prefix not recovered",done,err)}
    // A recreated object after confirmed deletion must never be adopted.
    capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,0)
    d=initialDetachedDriverFingerprint(t,c)
    if _,err=g.cancelInitialDetachedOneLocked(ctx,c,p,d);err==nil{t.Fatal("recreated object accepted")}
   })
  }
 }
}
func TestInitialCancellationRejectsGuardAndUncertainStage(t *testing.T){
 j,_,_,_,_,_,_:=initialNativeScopeFixture(t)
 d,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 step:=CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_cancel"}
 started,err:=advanceInitialCapabilityStage(j,d,CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"},200);if err!=nil{t.Fatal(err)}
 fp,err:=control.CapabilityJournalFingerprint(started);if err!=nil{t.Fatal(err)}
 if _,err=advanceInitialCancellation(started,fp,step,200);err==nil{t.Fatal("uncertain creation adopted")}
 for _,chain:=range append(j.Firewall.After.Final,j.Firewall.After.Temporary...){
  for _,status:=range []string{"started","created_complete"}{
   j,err=advanceInitialCapabilityStage(j,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:status},200);if err!=nil{t.Fatal(err)}
   d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
  }
 }
 j,err=advanceInitialGuardPreparation(j,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_guard"},200);if err!=nil{t.Fatal(err)}
 d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 if _,err=advanceInitialCancellation(j,d,step,200);err!=nil{t.Fatal("unguarded phase should cancel",err)}
 j,err=advanceInitialGuardPreparation(j,d,CapabilityJournalStep{Kind:"guard",Name:"NX4TX",Status:"started"},200);if err!=nil{t.Fatal(err)}
 d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 if _,err=advanceInitialCancellation(j,d,step,200);err==nil{t.Fatal("guard receipt discarded")}
}
