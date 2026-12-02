package cycle

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// cancelInitialDetachedOneLocked is unwired and only removes confirmed
// detached objects before any guard receipt. No traffic change or release.
// Caller holds shared lock. A stale measurement does not prevent safe
// deletion, but live scope, boot, journal and committed absence must agree.
// Phase entry and each chain removal are separate bounded operations.
func(g MetadataGate)cancelInitialDetachedOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(bool,error){
 if ctx==nil||g.Clock==nil||g.Files==nil||g.Runner==nil{return false,fmt.Errorf("missing initial cancellation adapters")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return false,err}
 if len(j.Guards)!=0{return false,fmt.Errorf("guarded abandonment requires independent native return proof")}
 for _,v:=range j.Stages{if v.Status!="created_complete"{return false,fmt.Errorf("uncertain initial creation requires review")}}
 last:=j.UpdatedUnix
 stamp:=func()(int64,error){
  if err:=ctx.Err();err!=nil{return 0,err}
  n:=g.Clock().Unix()
  if n<last||n<j.UpdatedUnix{return 0,fmt.Errorf("initial cancellation clock moved backward")}
  last=n
  boot,err:=runtime.BootID(g.Files);if err!=nil{return 0,err}
  if boot!=j.Identity.BootID{return 0,runtime.ErrDifferentBoot}
  return n,nil
 }
 audit:=func()error{
  if _,err:=stamp();err!=nil{return err}
  scope,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return err}
  n,err:=stamp();if err!=nil{return err}
  if scope.ObservedUnix>n||scope.ObservedUnix<j.UpdatedUnix{return fmt.Errorf("initial cancellation observation clock mismatch")}
  return nil
 }
 r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
 advance:=func(step CapabilityJournalStep)error{
  n,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialPreparationFileLocked(ctx,r,expected,step,n,advanceInitialCancellation);if err!=nil{return err}
  j=next
  expected,err=control.CapabilityJournalFingerprint(j)
  return err
 }
 if err=audit();err!=nil{return false,err}
 if j.Phase!="capability_initial_cancel"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_cancel"});err!=nil{return false,err}
  if err=audit();err!=nil{return false,err}
  return len(j.Stages)==0,nil
 }
 return removeInitialDetachedOne(ctx,g,&j,audit,advance)
}

// Same detached cleanup effect boundary for canceled and native-return
// transactions. Each caller retains its distinct phase and safety audit.
func removeInitialDetachedOne(ctx context.Context,g MetadataGate,j *control.CapabilityJournal,audit func()error,advance func(CapabilityJournalStep)error)(bool,error){
 var err error
 i:=len(j.Cleanup)
 started:=i>0&&j.Cleanup[i-1].Status=="started"
 if started{i--}
 if i==len(j.Stages){return true,nil}
 all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 chain:=all[i]
 if !started{
  if err=advance(CapabilityJournalStep{Kind:"cleanup",Name:chain.Name,Status:"started"});err!=nil{return false,err}
 }
 driver:=firewall.Driver{Runner:g.Runner}
 if err=driver.RemoveDetachedChecked(ctx,chain,audit);err!=nil{return false,err}
 if err=audit();err!=nil{return false,err}
 o,err:=driver.Inspect(ctx,chain)
 if err!=nil||o.Exists||o.Attached{return false,fmt.Errorf("initial cancellation absence unconfirmed: %v",err)}
 if err=advance(CapabilityJournalStep{Kind:"cleanup",Name:chain.Name,Status:"deleted"});err!=nil{return false,err}
 if err=audit();err!=nil{return false,err}
 // Completed cleanup retains journal until separately reviewed final clear.
 return len(j.Cleanup)==len(j.Stages),nil
}
