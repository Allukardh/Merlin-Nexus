package cycle

import (
 "context"
 "fmt"
 "os"
 "path/filepath"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// inspectInitialCapabilityPreparationLocked binds a read-only native
// detached-scope observation to an exact on-disk initial journal.
// The caller holds the existing control lock. No stage/guard/commit
// authority, health proof or physical admission follows from this read.
// Only the observed absence and identity at this boundary are established.
func(g MetadataGate)inspectInitialCapabilityPreparationLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(capabilityNativeScope,error){
 return g.inspectInitialPreparationStepLocked(ctx,c,p,expected,"")
}

func(g MetadataGate)inspectInitialPreparationStepLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,inFlight string)(capabilityNativeScope,error){
 return g.inspectInitialPreparationModeLocked(ctx,c,p,expected,inFlight,false,nil)
}

func(g MetadataGate)inspectInitialPreparationModeLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,inFlight string,review bool,observedKernel *CapabilityKernelObservation)(capabilityNativeScope,error){
 return g.inspectInitialPreparationKernelLocked(ctx,c,p,expected,inFlight,review,false,observedKernel)
}

func(g MetadataGate)inspectInitialPreparationKernelLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected,inFlight string,review,rollback bool,observedKernel *CapabilityKernelObservation)(capabilityNativeScope,error){
 var zero capabilityNativeScope
 read:=func()(control.CapabilityJournal,error){return g.readInitialStageJournalLocked(ctx,c,expected)}
 j,err:=read();if err!=nil{return zero,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return zero,err}
 record,err:=runtime.DecodeCapabilityRecord(j.After);if err!=nil{return zero,err}
 if p.Name!=record.Profile{return zero,fmt.Errorf("initial profile changed")}
 observed,err:=g.inspectCapabilityScopeLocked(ctx,p,
  runtime.CapabilityBinding{BootID:record.BootID,IntentFingerprint:record.IntentFingerprint,ProfileFingerprint:record.ProfileFingerprint},
  record.Input,record.LAN,j.UpdatedUnix,initialObservedSide(j),func()(CapabilityKernelObservation,error){
   k,err:=inspectInitialKernelWithRollback(ctx,g.Runner,j,inFlight,review,rollback)
   if err==nil&&observedKernel!=nil{*observedKernel=k}
   return k,err
  },nil)
 if err!=nil{return zero,err}
 again,err:=read()
 if err!=nil||!reflect.DeepEqual(j,again){return zero,fmt.Errorf("initial preparation changed during observation: %v",err)}
 if err=ctx.Err();err!=nil{return zero,err}
 return observed,nil
}

 // Caller holds the common lock. This binds the on-disk receipt, not
 // ownership of a kernel effect.
func(g MetadataGate)readInitialStageJournalLocked(ctx context.Context,c control.Controller,expected string)(control.CapabilityJournal,error){
 var zero control.CapabilityJournal
 if ctx==nil||expected==""||c.LockPath==""||c.Journal.Path==""||g.Store.Path==""{
  return zero,fmt.Errorf("incomplete initial preparation observation")
 }
 for _,pair:=range [][2]string{{c.Journal.Path,g.Store.Path},{c.Journal.Path,c.LockPath},{g.Store.Path,c.LockPath}}{
  if filepath.Clean(pair[0])==filepath.Clean(pair[1]){return zero,fmt.Errorf("initial observation path alias")}
 }
 var empty control.CapabilityJournal
  if err:=ctx.Err();err!=nil{return empty,err}
  if err:=capabilityJournalPrivateParent(c.Journal.Path);err!=nil{return empty,err}
  if err:=capabilityJournalPrivateParent(g.Store.Path);err!=nil{return empty,err}
  if err:=capabilityJournalAbsent(g.Store.Path);err!=nil{return empty,err}
  ji,err:=os.Lstat(c.Journal.Path);if err!=nil{return empty,err}
  li,err:=os.Lstat(c.LockPath);if err!=nil{return empty,err}
  if !li.Mode().IsRegular()||li.Mode().Perm()&0077!=0||os.SameFile(ji,li){
   return empty,fmt.Errorf("invalid control lock or initial journal alias")
  }
  j,err:=c.Journal.LoadCapability()
  if err!=nil||j==nil{return empty,fmt.Errorf("initial journal unavailable: %v",err)}
  if !j.Identity.BeforeAbsent{return empty,fmt.Errorf("initial preparation required")}
  d,err:=control.CapabilityJournalFingerprint(*j)
  if err!=nil||d!=expected{return empty,fmt.Errorf("initial journal identity changed")}
  return *j,nil
}
