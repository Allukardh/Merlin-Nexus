package cycle

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

// Unwired one-chain application. Both filter guards remain first and the
// entire exact initial ledger is already installed. This is structural
// evidence only; no commit, release or native admission follows.
func(g MetadataGate)attachInitialFinalOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(bool,error){
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if j.Phase!="capability_initial_rules"&&j.Phase!="capability_initial_attach"{return false,fmt.Errorf("initial final attachment outside phase")}
 clock,stamp,err:=g.initialPreparationClock(ctx,&j);if err!=nil{return false,err}
 audit:=func(inFlight string)error{
  if _,err:=stamp();err!=nil{return err}
  v,err:=g.inspectInitialPreparationStepLocked(ctx,c,p,expected,inFlight);if err!=nil{return err}
  if _,err=stamp();err!=nil{return err}
  clock.observed=v.ObservedUnix
  return clock.recheck()
 }
 if err=audit("");err!=nil{return false,err}
 advance:=func(step CapabilityJournalStep)error{
  now,err:=stamp();if err!=nil{return err}
  next,err:=advanceInitialPreparationFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},expected,step,now,advanceInitialAttachment)
  if err!=nil{return err};j=next;expected,err=control.CapabilityJournalFingerprint(j);return err
 }
 if j.Phase=="capability_initial_rules"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_attach"});err!=nil{return false,err}
  return false,audit("")
 }
 i:=len(j.InitialAttachments)
 if i==len(j.Firewall.After.Final){return true,nil}
 chain:=j.Firewall.After.Final[i]
 if err=advance(CapabilityJournalStep{Kind:"attach",Name:chain.Name,Status:"started"});err!=nil{return false,err}
 if err=audit(chain.Name);err!=nil{return false,err}
 if _,err=stamp();err!=nil{return false,err}
 if err=clock.recheck();err!=nil{return false,err}
 d:=firewall.Driver{Runner:g.Runner}
 if i<2{err=d.AttachBehindGuard(ctx,chain,j.Firewall.After.Temporary[i])}else{
  o,e:=d.Inspect(ctx,chain);if e!=nil{return false,e}
  if !o.Complete||o.Attached{return false,fmt.Errorf("mark chain must be detached")}
  err=d.AttachFirst(ctx,chain)
 }
 if err!=nil{return false,err}
 if err=advance(CapabilityJournalStep{Kind:"attach",Name:chain.Name,Status:"attached"});err!=nil{return false,err}
 if err=audit("");err!=nil{return false,err}
 return len(j.InitialAttachments)==len(j.Firewall.After.Final),nil
}
