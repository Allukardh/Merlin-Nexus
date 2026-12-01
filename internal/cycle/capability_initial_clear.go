package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// clearInitialCancellationLocked completes only an unguarded, fully
// cleaned initial cancellation. No active policy or committed state ever
// existed. Caller holds the existing lock. This is not release authority.
// The same selected native scope must be observed before and after the
// removal checkpoint; no new health sample or network mutation is needed.
func(g MetadataGate)clearInitialCancellationLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string,checkpoint func(string)error)error{
 if ctx==nil||g.Clock==nil||g.Files==nil||g.Runner==nil{return fmt.Errorf("incomplete initial clear adapters")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return err}
 if err=validateInitialCapabilityStages(j);err!=nil{return err}
 if j.Phase!="capability_initial_cancel"||len(j.Guards)!=0||len(j.Cleanup)!=len(j.Stages){
  return fmt.Errorf("initial cancellation not fully cleaned")
 }
 for _,v:=range j.Cleanup{if v.Status!="deleted"{return fmt.Errorf("unconfirmed initial cleanup")}}
 last:=j.UpdatedUnix
 stamp:=func()error{
  if err:=ctx.Err();err!=nil{return err}
  n:=g.Clock().Unix()
  if n<last{return fmt.Errorf("initial clear clock moved backward")}
  last=n
  boot,err:=runtime.BootID(g.Files);if err!=nil{return err}
  if boot!=j.Identity.BootID{return runtime.ErrDifferentBoot}
  return nil
 }
 audit:=func()(capabilityNativeScope,error){
  var zero capabilityNativeScope
  if err:=stamp();err!=nil{return zero,err}
  observed,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return zero,err}
  if err=stamp();err!=nil{return zero,err}
  if observed.ObservedUnix<j.UpdatedUnix||observed.ObservedUnix>last{return zero,fmt.Errorf("initial clear observation clock mismatch")}
  return observed,nil
 }
 first,err:=audit();if err!=nil{return err}
 before:=func()error{
  again,err:=audit();if err!=nil{return err}
  if again.ObservedUnix<first.ObservedUnix{return fmt.Errorf("initial clear observation moved backward")}
  again.ObservedUnix=first.ObservedUnix
  if !reflect.DeepEqual(first,again){return fmt.Errorf("initial clear native scope changed")}
  return nil
 }
 check:=func()error{
  again,err:=g.readInitialStageJournalLocked(ctx,c,expected)
  if err!=nil||!reflect.DeepEqual(j,again){return fmt.Errorf("initial clear journal or absent side changed: %v",err)}
  return stamp()
 }
 after:=func()error{
  if err:=capabilityJournalAbsent(g.Store.Path);err!=nil{return err}
  return stamp()
 }
 return removeCapabilityJournalFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},j,before,check,after,checkpoint)
}
