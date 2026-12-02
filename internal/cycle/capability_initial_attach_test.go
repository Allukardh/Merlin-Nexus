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

type initialAttachmentSim struct{*initialRuleSim}
func(f *initialAttachmentSim)Run(ctx context.Context,n string,args ...string)(string,error){
 if len(args)==7&&args[0]=="-t"&&args[2]=="-I"&&(args[6]=="NX4FA"||args[6]=="NX6FA"||args[6]=="NX6MA"){return f.apply.Run(ctx,n,args...)}
 return f.initialRuleSim.Run(ctx,n,args...)
}

func TestInitialFinalAttachmentBoundedAndInterrupted(t *testing.T){
 for _,fault:=range []int{0,1,2,3}{
  for _,after:=range []bool{false,true}{
   if fault==0&&after{continue}
   t.Run(fmt.Sprintf("%d_%t",fault,after),func(t *testing.T){
    j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
    ctx:=context.Background()
    l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
    f.raw[2]+="-A FORWARD -j RETURN\n";f.raw[3]+="-A FORWARD -j RETURN\n"
    s:=&capabilityStageGuardSim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    x:=&capabilityApplySim{capabilityKernelFake:f.capabilityKernelFake,journal:c.Journal}
    g.Runner=&initialAttachmentSim{&initialRuleSim{&initialDetachedDriverSim{f,s},x}}
    run:=func()(bool,error){return g.attachInitialFinalOneLocked(ctx,c,p,d)}
    if _,err=run();err==nil{t.Fatal("premature attachment")}
    for i:=0;i<5;i++{if _,err=g.stageInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    for i:=0;i<3;i++{if _,err=g.guardInitialCapabilityOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)}
    if _,err=run();err==nil{t.Fatal("attachment before ledger")}
    for i:=0;i<=len(j.AfterLedger.IPv6);i++{
     if _,err=g.applyInitialRuleOneLocked(ctx,c,p,d);err!=nil{t.Fatal(err)};d=initialDetachedDriverFingerprint(t,c)
    }
    base:=x.mutations
    if fault>0{x.failAt=base+fault;x.failAfter=after}
    if done,err:=run();err!=nil||done||x.mutations!=base{t.Fatal("phase entry",done,err)}
    d=initialDetachedDriverFingerprint(t,c)
    for i:=1;i<=3;i++{
     done,err:=run()
     cur,e:=c.Journal.LoadCapability();if e!=nil||cur==nil||len(cur.InitialAttachments)!=i{t.Fatal(cur,e)}
     for n,guard:=range j.Firewall.After.Temporary{
      o,e:=firewall.InspectTable(guard,f.raw[n+2]);if e!=nil||!o.Complete||o.Position!=1{t.Fatal("guard lost",o,e)}
     }
     if fault==i{
      if err==nil||done||cur.InitialAttachments[i-1].Status!="started"{t.Fatal("ambiguous effect",cur,err)}
      d=initialDetachedDriverFingerprint(t,c)
      assertInitialInterruptedReview(t,g,c,p,f,d,"attach",j.Firewall.After.Final[i-1].Name,after)
      x.failAt=0
      if done,err=run();err==nil||done||x.mutations!=base+i{t.Fatal("blind attachment retry")}
      return
     }
     if err!=nil||done!=(i==3)||cur.InitialAttachments[i-1].Status!="attached"{t.Fatal(cur,done,err)}
     k,e:=inspectInitialDetachedCapabilityKernel(ctx,f,*cur)
     want:="initial_applying";if i==3{want="initial_after"}
     if e!=nil||k.ActiveSide!=want{t.Fatal(k,e)}
     chain:=j.Firewall.After.Final[i-1]
     o,e:=firewall.InspectTable(chain,f.raw[i+1])
     pos:=2;if i==3{pos=1}
     if e!=nil||!o.Complete||o.Position!=pos{t.Fatal("wrong position",o,e)}
     d=initialDetachedDriverFingerprint(t,c)
    }
    if done,err:=run();err!=nil||!done||x.mutations!=base+3{t.Fatal("completed attachment",done,err)}
    if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("committed entry appeared")}
   })
  }
 }
}

func TestInitialAttachmentReceiptOrder(t *testing.T){
 j,_,_,_,_,_,d,_:=initialGuardedReturnFixture(t,2)
 j,err:=advanceInitialRulePreparation(j,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_rules"},200);if err!=nil{t.Fatal(err)}
 fp,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 phase:=CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_attach"}
 if _,err=advanceInitialAttachment(j,fp,phase,200);err==nil{t.Fatal("premature attachment phase")}
 for _,r:=range j.AfterLedger.IPv6{
  for _,status:=range []string{"started","installed"}{
   j,err=advanceInitialRulePreparation(j,fp,CapabilityJournalStep{Kind:"rule",Name:fmt.Sprint(r.Priority),Status:status},200);if err!=nil{t.Fatal(err)}
   fp,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
  }
 }
 j,err=advanceInitialAttachment(j,fp,phase,200);if err!=nil{t.Fatal(err)}
 fp,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
 for _,step:=range []CapabilityJournalStep{{Kind:"attach",Name:"NX6FA",Status:"started"},{Kind:"attach",Name:"NX4FA",Status:"attached"},{Kind:"phase",Phase:"capability_initial_return"}}{
  if _,err=advanceInitialAttachment(j,fp,step,200);err==nil{t.Fatal("invalid attachment receipt",step)}
 }
}
