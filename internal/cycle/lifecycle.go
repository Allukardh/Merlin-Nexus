package cycle

import(
 "reflect"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// LifecycleProposal routes work to an appropriate specialist planner.
// It never authorizes execution, promises recovery eligibility, or
// decides an effective VPN destination. Every writer must revalidate
// its own full contract under the shared control lock.
type LifecycleProposal struct{
 Action string `json:"action"`
 Reason string `json:"reason"`
 NeedsSample bool `json:"needs_sample"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func lifecycle(action,reason string,sample bool)LifecycleProposal{return LifecycleProposal{Action:action,Reason:reason,NeedsSample:sample}}
func ClassifyLifecycle(p config.AdaptiveProfile,boot string,prior *runtime.Record,pending *control.Record,current discovery.Snapshot,d drift.Report,lan firewall.LAN,now int64)LifecycleProposal{
 block:=func(s string)LifecycleProposal{return lifecycle("blocked",s,false)}
 if now<=0||boot==""{return block("boot or clock unavailable")}
 fp,e:=p.Fingerprint();if e!=nil{return block("invalid profile")}
 if prior!=nil{
  if e=prior.Validate();e!=nil||prior.BootID!=boot||prior.CommittedUnix>now{return block("invalid committed identity")}
 }
 if pending!=nil{
  // Pending work takes precedence even when drift is mixed. Never start
  // an ordinary cycle or repair over an interrupted transaction.
  if e=pending.Validate();e!=nil||pending.Identity==nil||pending.Identity.BootID!=boot{return block("pending journal identity unverified")}
  id:=pending.Identity
  if prior==nil{
   if !id.BeforeAbsent{return block("pending committed record missing")}
  }else{
   x,e:=runtime.Digest(*prior);if e!=nil||x!=id.BeforeDigest&&x!=id.AfterDigest{return block("pending record digest mismatch")}
  }
  // The new explicit zero intent is distinct from the abandoned selected
  // fingerprint. Only these dedicated recovery proposals may cross it.
  if pending.PartialRemoval!=nil{return block("partial removal evidence present; execution not enabled")}
  if pending.InitialAbort!=nil{
   if e=pendingInitialAbortScope(p,boot,prior,*pending,current,lan,now);e!=nil{return block("pending initial abort scope: "+e.Error())}
   return lifecycle("recover_initial_abort","pending guarded abandonment requires dedicated recovery",false)
  }
  if pending.Activation!=nil&&control.GuardedInitialAbortPhase(pending.Phase)&&current.Inventory.IntentStatus==inventory.IntentZero{
   if _,e=PrepareInitialAbort(p,boot,prior,*pending,current,lan,now);e!=nil{return block("guarded initial abort scope: "+e.Error())}
   return lifecycle("recover_initial_abort_start","explicit zero selection abandons fully guarded uncommitted activation",false)
  }
  if !freshIntent(current,now)||current.IntentFingerprint!=pending.Transition.IntentFingerprint{return block("pending native intent unavailable or changed")}
  if prior!=nil&&!reflect.DeepEqual(prior.LAN,lan){return block("pending LAN changed")}
  switch{
  case pending.Phase=="activate_cancel":return block("explicit initial cancellation requires completion")
  case pending.Activation!=nil&&id.BeforeAbsent:return lifecycle("recover_bootstrap","pending controlled bootstrap",true)
  case pending.Activation!=nil:return lifecycle("recover_activation","pending activation requires its dedicated recovery",true)
  case pending.Retirement!=nil:
   if pending.RetirementMode!=""{
    a,b,e:=DecodeExpandedRetirement(*pending);if e!=nil{return block("expanded retirement canonical evidence invalid")}
    if _,e=expandedRetirementCommittedSide(*pending,prior);e!=nil{return block("expanded retirement committed side invalid")}
    if a.ProfileFingerprint!=fp||a.Profile!=p.Name||now<b.CommittedUnix||!reflect.DeepEqual(b.LAN,lan){return block("expanded retirement profile, clock or LAN changed")}
    if current.Inventory.IntentStatus!=inventory.IntentZero||len(current.Inventory.VPNRules)==0||len(current.Inventory.Hosts)!=0{return block("expanded retirement requires explicit zero selection")}
    if strings.HasPrefix(pending.Phase,"retire_rollback"){
     if pending.RetirementMode!=control.RetirementRestorable{return block("forward-only retirement cannot roll back")}
     return lifecycle("recover_expanded_retirement_rollback","pending expanded retirement rollback",false)
    }
    return lifecycle("recover_expanded_retirement","pending expanded retirement requires its dedicated recovery",false)
   }
   if strings.HasPrefix(pending.Phase,"retire_rollback"){return lifecycle("recover_retirement_rollback","pending retirement rollback",false)}
   return lifecycle("recover_retirement","pending retirement requires its dedicated recovery",false)
  case pending.Forward!=nil:return lifecycle("recover_forward","pending forward convergence",true)
  case strings.HasPrefix(pending.Phase,"repair_"):return lifecycle("recover_repair","pending native rebuild repair",false)
  case pending.Transition.PreviousIntentFingerprint!="":return lifecycle("recover_intent","pending changed-intent transaction",false)
  default:return lifecycle("recover_cycle","pending ordinary transaction",false)
  }
 }
 if !freshIntent(current,now){return block("native inventory unavailable or stale")}
 zero:=current.Inventory.IntentStatus==inventory.IntentZero&&len(current.Inventory.VPNRules)>0&&len(current.Inventory.Hosts)==0
 selected:=current.Inventory.IntentStatus==inventory.IntentSelected&&len(current.Inventory.Hosts)>0
 if !zero&&!selected{return block("native selection not explicit")}
 if d.Classification!="intact"&&d.Classification!="missing_or_detached"{return block("unknown or conflicting owned policy")}
 if prior==nil{
  if d.Classification!="intact"{return block("no committed ownership for repair")}
  if zero{return lifecycle("enter_idle","explicit zero selection and no prior record",false)}
  return lifecycle("plan_bootstrap","selected devices with no prior record",true)
 }
 if !reflect.DeepEqual(prior.LAN,lan){return block("LAN migration required")}
 if prior.ProfileFingerprint==""{return block("prior profile identity unavailable")}
 sameIntent:=prior.IntentFingerprint==current.IntentFingerprint
 sameProfile:=prior.ProfileFingerprint==fp&&prior.Profile==p.Name
 if prior.Idle{
  if d.Classification!="intact"{return block("idle policy not clean")}
  if zero{return lifecycle("enter_idle","refresh or preserve clean idle metadata",false)}
  if !sameProfile{return block("update profile explicitly before activation")}
  if sameIntent{return block("selected inventory contradicts idle intent")}
  return lifecycle("plan_activation","changed selection from clean idle",true)
 }
 if prior.Kernel.Slot==""||len(prior.Kernel.Assignments)==0{return block("unsupported prior lifecycle state")}
 if d.Classification=="missing_or_detached"{
  if !sameIntent||!sameProfile{return block("repair must not reconcile changed intent or profile")}
  return lifecycle("repair","restore committed policy without ranking",false)
 }
 if zero{
  if sameIntent||!sameProfile{return block("zero intent or profile inconsistent with active state")}
  scope,e:=ClassifyRetirementPrior(*prior);if e!=nil{return block("retirement prior scope invalid")}
  if len(scope.Hosts)==1&&scope.Mode==RetirementRestorable{return lifecycle("plan_retirement","explicit zero selection with restorable prior overlay",false)}
  if _,e=PrepareExpandedIdleRelease(p,boot,*prior,current,lan,now);e!=nil{return block("expanded retirement scope not ready: "+e.Error())}
  return lifecycle("plan_expanded_retirement","explicit zero selection with expanded prior scope",false)
 }
 if sameIntent&&sameProfile{return lifecycle("plan_cycle","stable active intent",true)}
 if sameIntent{return lifecycle("plan_profile","explicit profile metadata reconciliation",true)}
 if !sameProfile{return block("reconcile profile and intent separately")}
 removed,mixed,e:=intentRemovalScope(*prior,current)
 if e!=nil{return block("intent membership: "+e.Error())}
 if removed{
  if mixed{return block("separate removal from additions or retained preference changes")}
  if _,e=PreparePartialRemoval(p,boot,*prior,current,lan,now);e!=nil{return block("partial removal scope not ready: "+e.Error())}
  return lifecycle("plan_partial_removal","strict retained subset requires explicit partial entry",false)
 }
 return lifecycle("plan_intent","changed selection; specialist must classify safe transition",true)
}
