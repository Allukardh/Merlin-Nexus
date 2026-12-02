package cycle

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// releaseInitialNativeOneLocked is unwired. The caller holds the existing
// lock. Only historical confirmed guards before application or after
// complete confirmed rollback may be released. Fresh independent evidence is mandatory for each exact
// journal, including the write-ahead receipt; no producer is supplied.
// A started release from an earlier invocation is never adopted or retried.
func(g MetadataGate)releaseInitialNativeOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,zeroIntent,target4,target6 string,independent CapabilityIndependentReader,maxAge int64)(bool,error){
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if j.Phase!="capability_initial_guard"&&j.Phase!="capability_initial_rollback"&&j.Phase!="capability_initial_return"{return false,fmt.Errorf("initial release outside release phase")}
 audit:=func(inFlight string)(initialGuardedReturnObservation,error){
  return g.inspectInitialGuardedReturnStepLocked(ctx,c,p,expected,zeroIntent,target4,target6,independent,maxAge,inFlight)
 }
 if _,err=audit("");err!=nil{return false,err}
 r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
 advance:=func(step CapabilityJournalStep)error{
  now:=g.Clock().Unix()
  boot,err:=runtime.BootID(g.Files);if err!=nil{return err}
  if boot!=j.Identity.BootID{return runtime.ErrDifferentBoot}
  next,err:=advanceInitialPreparationFileLocked(ctx,r,expected,step,now,func(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
   return advanceInitialNativeReturn(current,observed,zeroIntent,step,now)
  });if err!=nil{return err}
  j=next
  expected,err=control.CapabilityJournalFingerprint(j)
  return err
 }
 if j.Phase=="capability_initial_guard"||j.Phase=="capability_initial_rollback"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_return"});err!=nil{return false,err}
  _,err=audit("")
  return false,err
 }
 i:=len(j.Releases)
 if i==len(j.Guards){return true,nil}
 chain:=j.Firewall.After.Temporary[i]
 if err=advance(CapabilityJournalStep{Kind:"release",Name:chain.Name,Status:"started"});err!=nil{return false,err}
 v,err:=audit(chain.Name);if err!=nil{return false,err}
 if []runtime.CapabilityGuardState{v.Guard4,v.Guard6}[i]!=runtime.CapabilityGuardAttached{return false,fmt.Errorf("initial guard not attached")}
 d:=firewall.Driver{Runner:g.Runner}
 o,err:=d.Inspect(ctx,chain);if err!=nil{return false,err}
 if !o.Complete||!o.Attached||!o.First||o.Position!=1{return false,fmt.Errorf("initial guard changed before detach")}
 if _,err=g.readInitialStageJournalLocked(ctx,c,expected);err!=nil{return false,err}
 now:=g.Clock().Unix()
 if now<v.ObservedUnix||now-v.ObservedUnix>maxAge{return false,fmt.Errorf("native return evidence expired before detach")}
 boot,err:=runtime.BootID(g.Files);if err!=nil{return false,err}
 if boot!=j.Identity.BootID{return false,runtime.ErrDifferentBoot}
 if err=d.Detach(ctx,chain);err!=nil{return false,err}
 // Confirm the historical exact driver effect. Subsequent safety proof
 // must still succeed, and is never inferred from a detached chain.
 if err=advance(CapabilityJournalStep{Kind:"release",Name:chain.Name,Status:"detached"});err!=nil{return false,err}
 if _,err=audit("");err!=nil{return false,err}
 return len(j.Releases)==len(j.Guards),nil
}
