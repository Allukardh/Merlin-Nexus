package cycle

import (
 "context"
 "fmt"
 "os"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Route all read commands through the existing native discovery fake,
// and all mutations through the same receipt-aware firewall simulator.
type initialDetachedDriverSim struct{
 *capabilityNativeFake
 stage *capabilityStageGuardSim
}
func(f *initialDetachedDriverSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)>=3&&args[0]=="-t"&&(args[2]=="-N"||args[2]=="-A"||args[2]=="-I"){
  return f.stage.Run(ctx,n,args...)
 }
 return f.capabilityNativeFake.Run(ctx,n,args...)
}
func initialDetachedDriverFingerprint(t *testing.T,c control.Controller)string{
 t.Helper()
 j,err:=c.Journal.LoadCapability();if err!=nil||j==nil{t.Fatal("journal unavailable",err)}
 d,err:=control.CapabilityJournalFingerprint(*j);if err!=nil{t.Fatal(err)}
 return d
}

func TestInitialDetachedDriverCompletesAllStages(t *testing.T){
 j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
 ctx:=context.Background()
 l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
 s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
 g.Runner=&initialDetachedDriverSim{f,s}
 planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 total:=0
 for i,chain:=range planned{
  total+=1+len(chain.Rules)
  done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d)
  if err!=nil||done!=(i==len(planned)-1)||s.mutations!=total{t.Fatal(i,done,err,s.mutations,total)}
  d=initialDetachedDriverFingerprint(t,c)
  if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared",err)}
 }
 done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d)
 if err!=nil||!done||s.mutations!=total{t.Fatal("completed staging not read-only",done,err)}
 cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Stages)!=5||len(cur.Guards)!=0||cur.Phase!="capability_initial_prepare"{t.Fatal(cur,err)}
 for _,v:=range cur.Stages{if v.Status!="created_complete"{t.Fatal(v)}}
 for _,raw:=range f.raw{if strings.Contains(raw,"-j NX"){t.Fatal("attached initial chain")}}
}

func TestInitialDetachedDriverInterruptedEveryMutation(t *testing.T){
 j,_,_,_,_,_,_:=initialNativeScopeFixture(t)
 total:=0
 for _,c:=range append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...){total+=1+len(c.Rules)}
 for at:=1;at<=total;at++{
  for _,after:=range []bool{false,true}{
   t.Run(fmt.Sprintf("at_%d_after_%t",at,after),func(t *testing.T){
    _,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal,failAt:at,failAfter:after}
    g.Runner=&initialDetachedDriverSim{f,s}
    failed:=false
    for i:=0;i<5;i++{
     done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d)
     if err!=nil{failed=true;break}
     if done{t.Fatal("completed despite fault")}
     d=initialDetachedDriverFingerprint(t,c)
    }
    if !failed||s.mutations!=at{t.Fatal("fault not reached",s.mutations)}
    cur,err:=c.Journal.LoadCapability();if err!=nil||cur==nil||len(cur.Stages)==0{t.Fatal(cur,err)}
    status:=cur.Stages[len(cur.Stages)-1].Status
    if status!="created_partial"&&status!="uncertain"{t.Fatal("failure receipt",status)}
    d=initialDetachedDriverFingerprint(t,c)
    s.failAt=0
    if done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err==nil||done||s.mutations!=at{t.Fatal("interrupted stage adopted",done,err)}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared",err)}
   })
  }
 }
}

func TestInitialDetachedDriverRefusesEntryConflicts(t *testing.T){
 for _,name:=range []string{"stale_digest","stale_sample","wrong_boot","unowned","state_conflict","started"}{
  t.Run(name,func(t *testing.T){
   j,g,p,f,files,c,d:=initialNativeScopeFixture(t)
   ctx:=context.Background()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
   g.Runner=&initialDetachedDriverSim{f,s}
   switch name{
   case "stale_digest":d="wrong"
   case "stale_sample":g.Clock=func()time.Time{return time.Unix(1000,0)}
   case "wrong_boot":files.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
   case "unowned":chain:=j.Firewall.After.Final[0];capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,len(chain.Rules))
   case "state_conflict":if err=os.WriteFile(g.Store.Path,j.After,0600);err!=nil{t.Fatal(err)}
   case "started":
    if _,err=advanceInitialStageReceiptLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},d,CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[0].Name,Status:"started"},200);err!=nil{t.Fatal(err)}
    d=initialDetachedDriverFingerprint(t,c)
   }
   if done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err==nil||done||s.mutations!=0{t.Fatal("unsafe stage",done,err,s.mutations)}
  })
 }
}
