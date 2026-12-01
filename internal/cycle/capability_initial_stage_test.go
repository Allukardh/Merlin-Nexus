package cycle

import (
 "context"
 "fmt"
 "os"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestInitialDetachedStagesCanonicalAndObserved(t *testing.T){
 j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
 ctx:=context.Background()
 l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
 r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
 planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 for i,chain:=range planned{
  got,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d)
  if err!=nil||got.ActiveSide!="initial_absent"{t.Fatal(got,err)}
  j,err=advanceInitialStageReceiptLocked(ctx,r,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:"started"},200)
  if err!=nil{t.Fatal(err)}
  d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
  if _,err=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d);err==nil{t.Fatal("started receipt accepted with absent chain")}
  // Simulate an independently completed detached stage, not native execution.
  capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,len(chain.Rules))
  if _,err=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d);err==nil{t.Fatal("unconfirmed object adopted")}
  j,err=advanceInitialStageReceiptLocked(ctx,r,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:"created_complete"},200)
  if err!=nil||len(j.Stages)!=i+1{t.Fatal(j,err)}
  d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
  raw,err:=control.EncodeCapabilityJournal(j);if err!=nil{t.Fatal(err)}
  round,err:=control.DecodeCapabilityJournal(raw);if err!=nil||!reflect.DeepEqual(round,j){t.Fatal(round,err)}
  if ValidateCapabilityJournal(j)==nil{t.Fatal("ordinary transition accepted initial journal")}
  if _,err=AdvanceCapabilityJournal(j,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:"started"},200);err==nil{t.Fatal("ordinary advance accepted initial")}
  if _,err=os.Lstat(g.Store.Path);!os.IsNotExist(err){t.Fatal("unexpected committed state",err)}
 }
 got,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d)
 if err!=nil||got.ActiveSide!="initial_absent"{t.Fatal(got,err)}
 if _,err=advanceInitialStageReceiptLocked(ctx,r,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_guard"},200);err==nil{t.Fatal("guard phase authorized")}
 if _,err=createCapabilityJournalFileLocked(ctx,r,j,d);err==nil{t.Fatal("nonpristine initial creation accepted")}
}

func TestInitialDetachedStageRefusesAmbiguity(t *testing.T){
 for _,name:=range []string{"wrong_order","stale","backward_clock","guard","partial","uncertain","missing_confirmed","attached","wrong_body","unknown_chain","unstarted","state_conflict"}{
  t.Run(name,func(t *testing.T){
   j,g,p,f,_,c,d:=initialNativeScopeFixture(t)
   ctx:=context.Background()
   l,err:=runlock.Acquire(c.LockPath);if err!=nil{t.Fatal(err)};defer l.Release()
   r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
   chain:=j.Firewall.After.Final[0]
   step:=CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:"started"}
   now:=int64(200)
   switch name{
   case "wrong_order":step.Name=j.Firewall.After.Final[1].Name
   case "stale":d="wrong"
   case "backward_clock":now=199
   case "guard":step=CapabilityJournalStep{Kind:"guard",Name:"NX4TX",Status:"started"}
   case "state_conflict":if err=os.WriteFile(g.Store.Path,j.After,0600);err!=nil{t.Fatal(err)}
   }
   if name=="wrong_order"||name=="stale"||name=="backward_clock"||name=="guard"||name=="state_conflict"{
    if _,err=advanceInitialStageReceiptLocked(ctx,r,d,step,now);err==nil{t.Fatal("invalid write accepted")}
    return
   }
   if name=="unstarted"||name=="unknown_chain"{
    if name=="unstarted"{capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,len(chain.Rules))}else{f.raw[2]+="-N NX4FB\n"}
   }else{
    j,err=advanceInitialStageReceiptLocked(ctx,r,d,step,now);if err!=nil{t.Fatal(err)}
    d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
    status:="created_complete";if name=="partial"{status="created_partial"};if name=="uncertain"{status="uncertain"}
    j,err=advanceInitialStageReceiptLocked(ctx,r,d,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:status},now);if err!=nil{t.Fatal(err)}
    d,err=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
    if name!="missing_confirmed"{capabilityRemoveFixtureChain(f.capabilityKernelFake,chain,true,len(chain.Rules))}
    if name=="attached"{f.raw[2]+=fmt.Sprintf("-A FORWARD -j %s\n",chain.Name)}
    if name=="wrong_body"{f.raw[2]+=fmt.Sprintf("-A %s -j DROP\n",chain.Name)}
    if name=="partial"||name=="uncertain"{
     if _,err=advanceInitialStageReceiptLocked(ctx,r,d,CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[1].Name,Status:"started"},now);err==nil{t.Fatal("advanced interrupted stage")}
    }
   }
   if got,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,d);err==nil||!reflect.DeepEqual(got,capabilityNativeScope{}){t.Fatal("unsafe observation",got,err)}
  })
 }
}
