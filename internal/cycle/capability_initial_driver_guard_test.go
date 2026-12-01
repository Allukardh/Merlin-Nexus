package cycle

import (
 "context"
 "fmt"
 "os"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestInitialGuardDriverAndInterruptedAttachments(t *testing.T){
 for _,failAt:=range []int{0,1,2}{
  for _,after:=range []bool{false,true}{
   if failAt==0&&after{continue}
   t.Run(fmt.Sprintf("guard_%d_after_%t",failAt,after),func(t *testing.T){
    j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    // Native parent rows let the existing simulator insert at position 1.
    f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    g.Runner=&initialDetachedDriverSim{f,s}
    if done,err:=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err==nil||done||s.mutations!=0{t.Fatal("premature guard phase",done,err)}
    for i:=0;i<5;i++{
     done,err:=g.stageInitialCapabilityOneLocked(ctx,c,p,d);if err!=nil||done!=(i==4){t.Fatal(done,err)}
     d=initialDetachedDriverFingerprint(t,c)
    }
    base:=s.mutations
    if failAt>0{s.failAt=base+failAt;s.failAfter=after}
    done,err:=g.guardInitialCapabilityOneLocked(ctx,c,p,d)
    if err!=nil||done||s.mutations!=base{t.Fatal("phase entry",done,err)}
    d=initialDetachedDriverFingerprint(t,c)
    if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err==nil{t.Fatal("stage after guard phase")}
    for i:=1;i<=2;i++{
     done,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d)
     d=initialDetachedDriverFingerprint(t,c)
     cur,e:=c.Journal.LoadCapability();if e!=nil||cur==nil{t.Fatal(e)}
     if failAt==i{
      if err==nil||done||s.mutations!=base+i||len(cur.Guards)!=i||cur.Guards[i-1].Status!="started"{t.Fatal("missing uncertain guard evidence",cur,err)}
      s.failAt=0
      if done,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err==nil||done||s.mutations!=base+i{t.Fatal("interrupted guard adopted")}
      return
     }
     if err!=nil||done!=(i==2)||len(cur.Guards)!=i||cur.Guards[i-1].Status!="attached"{t.Fatal(cur,done,err)}
     k,err:=inspectInitialDetachedCapabilityKernel(ctx,f,*cur)
     if err!=nil||k.Guard4!=runtime.CapabilityGuardAttached||((k.Guard6==runtime.CapabilityGuardAttached)!=(i==2)){t.Fatal(k,err)}
    }
    if done,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil||!done||s.mutations!=base+2{t.Fatal("completed guards not read-only",done,err)}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
    for _,chain:=range j.Firewall.After.Final{for _,raw:=range f.raw{if strings.Contains(raw,"-j "+chain.Name){t.Fatal("final policy attached")}}}
   })
  }
 }
}

func TestInitialGuardJournalRefusesInvalidReceipts(t *testing.T){
 j,_,_,_,_,_,_:=initialNativeScopeFixture(t)
 d,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 if _,err=advanceInitialGuardPreparation(j,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_guard"},200);err==nil{t.Fatal("guard before stages")}
 for _,chain:=range append(j.Firewall.After.Final,j.Firewall.After.Temporary...){
  for _,status:=range []string{"started","created_complete"}{
   j,err=advanceInitialCapabilityStage(j,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:status},200);if err!=nil{t.Fatal(err)}
   d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
  }
 }
 j,err=advanceInitialGuardPreparation(j,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_guard"},200);if err!=nil{t.Fatal(err)}
 d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 for _,step:=range []CapabilityJournalStep{{Kind:"guard",Name:"NX6TX",Status:"started"},{Kind:"guard",Name:"NX4TX",Status:"attached"},{Kind:"phase",Phase:"capability_apply"},{Kind:"release",Name:"NX4TX",Status:"started"}}{
  if _,err=advanceInitialGuardPreparation(j,d,step,200);err==nil{t.Fatal("invalid guard receipt",step)}
 }
}
