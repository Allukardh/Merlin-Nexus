package cycle

import(
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type LifecycleInspection struct{
 BootID string `json:"boot_id"`
 PendingPhase string `json:"pending_phase,omitempty"`
 PendingDigest string `json:"pending_digest,omitempty"`
 CommittedIntentFingerprint string `json:"committed_intent_fingerprint,omitempty"`
 CommittedDigest string `json:"committed_digest,omitempty"`
 IntentFingerprint string `json:"intent_fingerprint,omitempty"`
 IntentStatus string `json:"intent_status"`
 LAN firewall.LAN `json:"lan"`
 Drift drift.Report `json:"drift"`
 Proposal LifecycleProposal `json:"proposal"`
 Partial *PartialLifecycleDiagnostic `json:"partial,omitempty"`
 Issues []string `json:"issues,omitempty"`
}
// InspectLifecycle serializes observation with Nexus writers, not native
// firmware. Only lock metadata may be written. No health probe under lock.
func(g MetadataGate)InspectLifecycle(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(LifecycleInspection,error){return g.inspectLifecycle(ctx,c,p,"","")}
func(g MetadataGate)inspectLifecycle(ctx context.Context,c control.Controller,p config.AdaptiveProfile,target4,target6 string)(out LifecycleInspection,err error){
 out.Proposal=lifecycle("blocked","inspection incomplete",false)
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""||c.Journal.Path==""{return out,fmt.Errorf("incomplete lifecycle adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.Partial=nil}}()
 return g.inspectLifecycleLocked(ctx,c,p,target4,target6)
}

// Caller holds the common control lock; this variant permits a single
// explicit specialist observation to bind lifecycle and route evidence.
func(g MetadataGate)inspectLifecycleLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,target4,target6 string)(out LifecycleInspection,err error){
 out.Proposal=lifecycle("blocked","inspection incomplete",false)
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};out.BootID=boot
 // Schema-2 state is never passed to the legacy planner or recovery
 // dispatcher. A validated documentary hold is still not live admission.
 if hold,handled,e:=g.inspectCapabilityStartupLocked(ctx,c,boot);handled||e!=nil{return hold,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e}
 j,e:=c.Journal.Load();if e!=nil{return out,e}
 var ledger kernelrules.Ledger
 var specs []firewall.Chain
 if prior!=nil{
  out.CommittedIntentFingerprint=prior.IntentFingerprint
  out.CommittedDigest,e=runtime.Digest(*prior);if e!=nil{return out,e}
  ledger=prior.Kernel.Ledger;specs=prior.Kernel.Chains
 }
 if j!=nil{out.PendingPhase=j.Phase;out.PendingDigest,e=control.RecordFingerprint(*j);if e!=nil{return out,e}}
 s:=discovery.Read(ctx,g.Runner,g.Files,g.Clock().Unix())
 out.IntentFingerprint=s.IntentFingerprint;out.IntentStatus=s.Inventory.IntentStatus
 out.Drift=drift.Read(ctx,g.Runner,ledger,specs)
 block:=func(reason string)(LifecycleInspection,error){out.Partial=nil;out.Proposal=lifecycle("blocked",reason,false);out.Issues=append(out.Issues,reason);return out,nil}
 live:=kernelrules.Ledger{}
 live.IPv4,e=kernelrules.ParseReserved(kernelrules.V4,s.Rules4);if e!=nil{return block(e.Error())}
 live.IPv6,e=kernelrules.ParseReserved(kernelrules.V6,s.Rules6);if e!=nil{return block(e.Error())}
 allowed:=ledger
 if j!=nil{
  allowed=kernelrules.Ledger{IPv4:append(append([]kernelrules.Rule{},j.Before.IPv4...),j.After.IPv4...),IPv6:append(append([]kernelrules.Rule{},j.Before.IPv6...),j.After.IPv6...)}
  if j.Firewall!=nil{specs=append(append(append([]firewall.Chain{},j.Firewall.Before...),j.Firewall.After.Final...),j.Firewall.After.Temporary...)}
 }
 contains:=func(got,want []kernelrules.Rule)bool{m:=map[kernelrules.Rule]bool{};for _,v:=range want{m[v]=true};for _,v:=range got{if !m[v]{return false}};return true}
 if !contains(live.IPv4,allowed.IPv4)||!contains(live.IPv6,allowed.IPv6){return block("unknown reserved rule")}
 // Only diagnostic evidence, not adoption or recovery authorization.
 d:=firewall.Driver{Runner:g.Runner}
 var observed []firewall.Chain
 for _,v:=range specs{
  o,e:=d.Inspect(ctx,v);if e!=nil{return block(e.Error())}
  if !o.Exists{continue}
  if !o.Complete&&j==nil{return block("partial committed chain")}
  v.Rules=v.Rules[:o.PrefixLength];observed=append(observed,v)
 }
 audit:=preflight.Audit(ctx,g.Runner,s,live,observed)
 out.LAN=audit.LAN
 out.Issues=append(out.Issues,audit.Issues...)
 out.Issues=append(out.Issues,doctor.LegacyHooks(g.Files,g.Hooks)...)
 if !audit.Ready||len(out.Issues)!=0{return block("native audit not ready")}
 if target4!=""||target6!=""{
  if target4==""||target6==""||j!=nil||prior==nil||prior.Idle||out.Drift.Classification!="intact"||prior.IntentFingerprint!=s.IntentFingerprint{return block("active verification requires coherent committed policy")}
  ev,e:=routeverify.Verify(ctx,g.Runner,prior.Projection,prior.LAN.Interface,target4,target6)
  if e!=nil||!ev.Complete{return block(fmt.Sprintf("active forwarded route verification incomplete: %v",e))}
 }
 now:=g.Clock().Unix()
 next:=discovery.Read(ctx,g.Runner,g.Files,now)
 if !freshIntent(next,now)||s.IntentFingerprint!=next.IntentFingerprint||s.Rules4!=next.Rules4||s.Rules6!=next.Rules6||s.WAN4.Raw!=next.WAN4.Raw||s.WAN6.Raw!=next.WAN6.Raw{return block("native evidence changed during inspection")}
 // Detect visible firewall changes on the non-journal side as well.
 if j==nil&&!reflect.DeepEqual(out.Drift,drift.Read(ctx,g.Runner,ledger,specs)){return block("firewall evidence changed during inspection")}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e}
 pending,e:=c.Journal.Load();if e!=nil{return out,e}
 if !reflect.DeepEqual(saved,prior)||!reflect.DeepEqual(pending,j){return block("committed state or journal changed during inspection")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Proposal=ClassifyLifecycle(p,boot,prior,j,next,out.Drift,audit.LAN,now)
 if j!=nil&&j.PartialRemoval!=nil{
  diagnostic,e:=inspectPartialLifecycle(ctx,g.Runner,p,boot,prior,*j,next,audit.LAN,now,live,observed);if e!=nil{return block(e.Error())}
  // Recheck both removed and retained identity, even after persistence.
  q,e:=DecodePartialRemoval(*j);if e!=nil{return block(e.Error())}
  latest:=discovery.Read(ctx,g.Runner,g.Files,g.Clock().Unix())
  if !samePartialNative(next,latest,q.Before)||latest.ObservedAt<next.ObservedAt{return block("partial lifecycle native evidence changed")}
  again,e:=inspectPartialLifecycle(ctx,g.Runner,p,boot,prior,*j,latest,audit.LAN,latest.ObservedAt,live,observed)
  if e!=nil||!reflect.DeepEqual(diagnostic,again){return block(fmt.Sprintf("partial lifecycle evidence changed: %v",e))}
  // A final identity check follows the additional structural reads.
  b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
  st,e:=g.Store.Load(boot);if e!=nil{return out,e}
  saved,e:=c.Journal.Load();if e!=nil{return out,e}
  if !reflect.DeepEqual(st,prior)||!reflect.DeepEqual(saved,j){return block("partial lifecycle identity changed")}
  if e=ctx.Err();e!=nil{return out,e}
  out.Partial=diagnostic
  return out,nil
 }
 if j!=nil{
  switch out.Proposal.Action{
  case "recover_initial_abort_start":
   q,e:=PrepareInitialAbort(p,boot,prior,*j,next,audit.LAN,now);if e!=nil{return block(e.Error())}
   stage,e:=control.InspectInitialAbortStage(ctx,g.Runner,*j);if e!=nil{return block(e.Error())}
   if !reflect.DeepEqual(stage.Plan.Ledger,live){return block("initial abort ledger changed during inspection")}
   if _,e=initialAbortRecord(*j,q,stage);e!=nil{return block(e.Error())}
  case "recover_initial_abort":
   stage,e:=control.InspectPendingInitialAbortStage(ctx,g.Runner,*j);if e!=nil{return block(e.Error())}
   if !reflect.DeepEqual(stage.Plan.Ledger,live){return block("pending initial abort ledger changed during inspection")}
  }
 }
 // A pure proposal is not permission to recover. For explicit retirement,
 // also refuse visibly invalid phase/guard shape and native identity before
 // scheduling. The specialist repeats the full audit under its writer lock.
 if j!=nil&&j.RetirementMode!=""&&out.Proposal.Action!="blocked"{
  a,b,e:=DecodeExpandedRetirement(*j);if e!=nil{return block(e.Error())}
  stage,e:=control.InspectExpandedRetirementStage(ctx,g.Runner,*j);if e!=nil{return block(e.Error())}
  if e=expandedNativeScope(next,a,b,now,stage.Plan.Ledger);e!=nil{return block(e.Error())}
  if !reflect.DeepEqual(stage.Plan.Ledger,live){return block("expanded retirement ledger changed during inspection")}
 }
 return out,nil
}

// CheckActive performs a light read-only route simulation, not health
// measurement, and binds the result to the worker's original observation.
func(g IntentGate)CheckActive(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection)error{
 if g.Target4==""||g.Target6==""||expected.Proposal.Action!="plan_cycle"||expected.PendingPhase!=""||expected.CommittedDigest==""{return fmt.Errorf("invalid active-check evidence")}
 got,e:=g.MetadataGate.inspectLifecycle(ctx,c,p,g.Target4,g.Target6)
 if e!=nil{return e}
 if got.Proposal.Action!="plan_cycle"||got.BootID!=expected.BootID||got.CommittedDigest!=expected.CommittedDigest||got.IntentFingerprint!=expected.IntentFingerprint{return fmt.Errorf("active policy verification changed or incomplete: %v",got.Issues)}
 return nil
}
