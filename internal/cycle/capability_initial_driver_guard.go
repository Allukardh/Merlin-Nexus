package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

// guardInitialCapabilityOneLocked is an unwired initial guard effect.
// Caller holds the existing lock. Independent live admission, including
// a verified safe recovery path, is required before any native caller.
// Phase entry and each attachment are separate bounded operations.
// A started guard receipt is review-only, even if its shape is exact.
func(g MetadataGate)guardInitialCapabilityOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(bool,error){
 if ctx==nil||g.Runner==nil{return false,fmt.Errorf("missing initial guard adapters")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return false,err}
 if j.Phase!="capability_initial_prepare"&&j.Phase!="capability_initial_guard"{return false,fmt.Errorf("initial guard outside preparation")}
 clock,stamp,err:=g.initialPreparationClock(ctx,&j);if err!=nil{return false,err}
 if _,err=stamp();err!=nil{return false,err}
 pre,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return false,err}
 if _,err=stamp();err!=nil{return false,err}
 clock.observed=pre.ObservedUnix
 if err=clock.recheck();err!=nil{return false,err}
 r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
 advance:=func(step CapabilityJournalStep)error{
  now,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialGuardReceiptLocked(ctx,r,expected,step,now);if err!=nil{return err}
  j=next
  expected,err=control.CapabilityJournalFingerprint(j)
  return err
 }
 audit:=func()error{
  post,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return err}
  now,err:=stamp();if err!=nil{return err}
  if post.ObservedUnix>now||now-post.ObservedUnix>clock.maxAge{return fmt.Errorf("initial guard observation stale")}
  return nil
 }
 if j.Phase=="capability_initial_prepare"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_guard"});err!=nil{return false,err}
  return false,audit()
 }
 if len(j.Guards)==2{return true,nil}
 chain:=j.Firewall.After.Temporary[len(j.Guards)]
 if err=advance(CapabilityJournalStep{Kind:"guard",Name:chain.Name,Status:"started"});err!=nil{return false,err}
 again,err:=g.readInitialStageJournalLocked(ctx,c,expected)
 if err!=nil||!reflect.DeepEqual(again,j){return false,fmt.Errorf("started guard changed: %v",err)}
 if _,err=stamp();err!=nil{return false,err}
 if err=clock.recheck();err!=nil{return false,err}
 driver:=firewall.Driver{Runner:g.Runner}
 // Never intentionally adopt an already attached guard. Driver inspection
 // and the shared lock protect cooperating writers, not external races.
 o,err:=driver.Inspect(ctx,chain)
 if err!=nil||!o.Complete||o.Attached{return false,fmt.Errorf("guard must be exact and detached: %v",err)}
 if err=driver.AttachFirst(ctx,chain);err!=nil{return false,err}
 if err=advance(CapabilityJournalStep{Kind:"guard",Name:chain.Name,Status:"attached"});err!=nil{return false,err}
 if err=audit();err!=nil{return false,err}
 return len(j.Guards)==2,nil
}
