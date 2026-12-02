package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// No native caller. The shared lock is held by the caller; historical
// release receipts must all be confirmed, and every deletion needs the
// same fresh independent return audit as the release. Never discard an
// incomplete or uncertain release or manufacture a committed state.
func(g MetadataGate)cleanupInitialNativeReturnOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,zeroIntent,target4,target6 string,independent CapabilityIndependentReader,maxAge int64)(bool,error){
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return false,err}
 if (j.Phase!="capability_initial_return"&&j.Phase!="capability_initial_return_cleanup")||j.NativeReturnIntent!=zeroIntent||len(j.Releases)!=len(j.Guards){return false,fmt.Errorf("initial return not fully released")}
 for _,v:=range j.Releases{if v.Status!="detached"{return false,fmt.Errorf("unconfirmed initial release")}}
 last:=j.UpdatedUnix
 stamp:=func()(int64,error){
  if err:=ctx.Err();err!=nil{return 0,err}
  now:=g.Clock().Unix();if now<last{return 0,fmt.Errorf("initial return cleanup clock moved backward")};last=now
  boot,err:=runtime.BootID(g.Files);if err!=nil{return 0,err};if boot!=j.Identity.BootID{return 0,runtime.ErrDifferentBoot}
  return now,nil
 }
 audit:=func()error{
  if g.Clock==nil||g.Files==nil{return fmt.Errorf("incomplete cleanup adapters")}
  if _,err:=stamp();err!=nil{return err}
  v,err:=g.inspectInitialGuardedReturnLocked(ctx,c,p,expected,zeroIntent,target4,target6,independent,maxAge);if err!=nil{return err}
  now,err:=stamp();if err!=nil{return err}
  if now<v.ObservedUnix||now-v.ObservedUnix>maxAge||v.Guard4!=runtime.CapabilityGuardDetached||v.Guard6!=runtime.CapabilityGuardDetached{return fmt.Errorf("initial return cleanup safety changed")}
  return nil
 }
 advance:=func(step CapabilityJournalStep)error{
  n,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialPreparationFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},expected,step,n,func(current control.CapabilityJournal,observed string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
   return advanceInitialNativeReturn(current,observed,zeroIntent,step,now)
  })
  if err!=nil{return err};j=next;expected,err=control.CapabilityJournalFingerprint(j);return err
 }
 if err=audit();err!=nil{return false,err}
 if j.Phase=="capability_initial_return"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_return_cleanup"});err!=nil{return false,err}
  return false,audit()
 }
 return removeInitialDetachedOne(ctx,g,&j,audit,advance)
}

// Final clear uses the shared durable unlink and fresh native-return
// evidence, including a second identical structural capture. Errors
// after unlink remain ambiguous; never recreate the transaction.
func(g MetadataGate)clearInitialNativeReturnLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,zeroIntent,target4,target6 string,independent CapabilityIndependentReader,maxAge int64,checkpoint func(string)error)error{
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return err}
 if err=validateInitialCapabilityStages(j);err!=nil{return err}
 if j.Phase!="capability_initial_return_cleanup"||j.NativeReturnIntent!=zeroIntent||len(j.Cleanup)!=len(j.Stages){return fmt.Errorf("initial return cleanup incomplete")}
 for _,v:=range j.Cleanup{if v.Status!="deleted"{return fmt.Errorf("initial return deletion unconfirmed")}}
 first,err:=g.inspectInitialGuardedReturnLocked(ctx,c,p,expected,zeroIntent,target4,target6,independent,maxAge);if err!=nil{return err}
 last:=g.Clock().Unix()
 latest:=first
 before:=func()error{
  if g.Clock().Unix()<last{return fmt.Errorf("initial return clear clock moved backward")}
  again,err:=g.inspectInitialGuardedReturnLocked(ctx,c,p,expected,zeroIntent,target4,target6,independent,maxAge);if err!=nil{return err}
  if again.ObservedUnix<first.ObservedUnix{return fmt.Errorf("initial return proof regressed")}
  latest=again;again.ObservedUnix=first.ObservedUnix
  if !reflect.DeepEqual(first,again){return fmt.Errorf("initial return clear evidence changed")}
  now:=g.Clock().Unix();if now<last{return fmt.Errorf("initial return clear clock regressed")};last=now
  return nil
 }
 stamp:=func()error{
  if err:=ctx.Err();err!=nil{return err}
  now:=g.Clock().Unix();if now<last||now<latest.ObservedUnix||now-latest.ObservedUnix>maxAge{return fmt.Errorf("initial return clear proof expired")};last=now
  boot,err:=runtime.BootID(g.Files);if err!=nil{return err};if boot!=j.Identity.BootID{return runtime.ErrDifferentBoot}
  return nil
 }
 check:=func()error{
  again,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil||!reflect.DeepEqual(j,again){return fmt.Errorf("initial return journal or absent side changed: %v",err)}
  return stamp()
 }
 after:=func()error{if err:=capabilityJournalAbsent(g.Store.Path);err!=nil{return err};return stamp()}
 return removeCapabilityJournalFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},j,before,check,after,checkpoint)
}
