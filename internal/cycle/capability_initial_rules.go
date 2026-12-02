package cycle

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// Unwired initial application, one exact IPv6 ledger addition at a time.
// The caller holds the common lock. Both guards stay first; final chains
// remain detached. A started rule from an earlier call is review-only.
// This structural gate is not independent path admission.
func(g MetadataGate)applyInitialRuleOneLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(bool,error){
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return false,err}
 if j.Phase!="capability_initial_guard"&&j.Phase!="capability_initial_rules"{return false,fmt.Errorf("initial rule outside application phase")}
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
  next,err:=advanceInitialPreparationFileLocked(ctx,CapabilityRecoveryReader{Controller:c,Committed:g.Store},expected,step,now,advanceInitialRulePreparation)
  if err!=nil{return err};j=next;expected,err=control.CapabilityJournalFingerprint(j);return err
 }
 if j.Phase=="capability_initial_guard"{
  if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_initial_rules"});err!=nil{return false,err}
  if err=audit("");err!=nil{return false,err}
  return len(j.AfterLedger.IPv6)==0,nil
 }
 i:=len(j.InitialRules)
 if i==len(j.AfterLedger.IPv6){return true,nil}
 name:=fmt.Sprint(j.AfterLedger.IPv6[i].Priority)
 if err=advance(CapabilityJournalStep{Kind:"rule",Name:name,Status:"started"});err!=nil{return false,err}
 if err=audit(name);err!=nil{return false,err}
 if _,err=stamp();err!=nil{return false,err}
 if err=clock.recheck();err!=nil{return false,err}
 if err=kernelrules.Reconcile(ctx,g.Runner,kernelrules.V6,j.AfterLedger.IPv6[:i],j.AfterLedger.IPv6[:i+1]);err!=nil{return false,err}
 if err=advance(CapabilityJournalStep{Kind:"rule",Name:name,Status:"installed"});err!=nil{return false,err}
 if err=audit("");err!=nil{return false,err}
 return len(j.InitialRules)==len(j.AfterLedger.IPv6),nil
}
