package cycle

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// stageInitialCapabilityOneLocked is an unwired, bounded detached effect.
// Caller must hold the existing control lock and establish actual live
// admission before any future native use. A sample timestamp is not health
// proof. There is no attach, delete, commit or guard release here.
// A started receipt is never resumed by this function on a later call.
func(g MetadataGate)stageInitialCapabilityOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(bool,error){
 if ctx==nil||g.Clock==nil||g.Files==nil||g.Runner==nil{return false,fmt.Errorf("incomplete detached stage adapters")}
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if err=validateInitialCapabilityStages(j);err!=nil{return false,err}
 if j.Phase!="capability_initial_prepare"{return false,fmt.Errorf("detached stage outside initial preparation")}
 clock,stamp,err:=g.initialPreparationClock(ctx,&j)
 if err!=nil{return false,err}
 if _,err=stamp();err!=nil{return false,err}
 pre,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return false,err}
 now,err:=stamp();if err!=nil{return false,err}
 if pre.ObservedUnix>now||now-pre.ObservedUnix>clock.maxAge{return false,fmt.Errorf("initial stage observation stale")}
 clock.observed=pre.ObservedUnix
 planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 i:=len(j.Stages)
 if i==len(planned){return true,nil}
 chain:=planned[i]
 r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
 advance:=func(status string)error{
  now,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialStageReceiptLocked(ctx,r,expected,CapabilityJournalStep{Kind:"stage",Name:chain.Name,Status:status},now)
  if err!=nil{return err}
  j=next
  expected,err=control.CapabilityJournalFingerprint(j)
  return err
 }
 if err=advance("started");err!=nil{return false,err}
 // The exact write-ahead record and absent committed entry must remain
 // present before invoking the detached driver. A changed boot/time or
 // failed read leaves the started receipt for review, not automatic retry.
 again,err:=g.readInitialStageJournalLocked(ctx,c,expected)
 if err!=nil||!reflect.DeepEqual(again,j){return false,fmt.Errorf("started stage changed: %v",err)}
 if _,err=stamp();err!=nil{return false,err}
 if err=clock.recheck();err!=nil{return false,err}
 driver:=firewall.Driver{Runner:g.Runner}
 created,e:=driver.StageTracked(ctx,chain)
 if e!=nil{
  status:="uncertain";if created{status="created_partial"}
  return false,errors.Join(e,advance(status))
 }
 if !created{return false,fmt.Errorf("detached creation unconfirmed")}
 // StageTracked has inspected the exact completed detached object.
 // Record its historical effect, then re-audit the entire current scope.
 // Any failed write leaves review evidence; never delete or adopt on error.
 if err=advance("created_complete");err!=nil{return false,err}
 post,err:=g.inspectInitialCapabilityPreparationLocked(ctx,c,p,expected);if err!=nil{return false,err}
 now,err=stamp();if err!=nil{return false,err}
 if post.ObservedUnix>now||now-post.ObservedUnix>clock.maxAge{return false,fmt.Errorf("initial stage completion observation stale")}
 return len(j.Stages)==len(planned),nil
}

 // Shared freshness/boot checks, not operational health or packet proof.
func(g MetadataGate)initialPreparationClock(ctx context.Context,j *control.CapabilityJournal)(*capabilityWriteClock,func()(int64,error),error){
 if ctx==nil||g.Clock==nil||g.Files==nil||j==nil{return nil,nil,fmt.Errorf("missing initial preparation clock adapters")}
 record,err:=runtime.DecodeCapabilityRecord(j.After);if err!=nil{return nil,nil,err}
 clock:=&capabilityWriteClock{now:func()int64{return g.Clock().Unix()},maxAge:health.DefaultMaxAgeSec}
 stamp:=func()(int64,error){
  if err:=ctx.Err();err!=nil{return 0,err}
  now,err:=clock.sample();if err!=nil{return 0,err}
  if now<j.UpdatedUnix||record.LastSampleUnix<=0||record.LastSampleUnix>now||now-record.LastSampleUnix>clock.maxAge{return 0,fmt.Errorf("initial preparation sample or journal stale")}
  boot,err:=runtime.BootID(g.Files);if err!=nil{return 0,err}
  if boot!=j.Identity.BootID{return 0,runtime.ErrDifferentBoot}
  return now,nil
 }
 return clock,stamp,nil
}
