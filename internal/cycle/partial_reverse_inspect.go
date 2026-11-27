package cycle

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type PartialReverseInspection struct {
 Plan *control.PartialReversePlan `json:"plan,omitempty"`
 Stage control.PartialRemovalStageInspection `json:"stage"`
 Retained routeverify.Result `json:"retained"`
 Restored routeverify.PartialRemovalResult `json:"restored"`
 ProofBoundary string `json:"proof_boundary,omitempty"`
 JournalFingerprint string `json:"journal_fingerprint,omitempty"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// InspectPartialReverse provides an advisory entry observation, not a
// reverse writer. In particular it does not demand the failed removed
// host forward route proof. Only retained routes are meaningful until
// the prior rules and chains have actually been restored.
func(g IntentGate)InspectPartialReverse(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(PartialReverseInspection,error){
 return g.inspectPartialReverse(ctx,c,p,digest,false)
}

func(g IntentGate)InspectPendingPartialReverse(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(PartialReverseInspection,error){
 return g.inspectPartialReverse(ctx,c,p,digest,true)
}

func(g IntentGate)inspectPartialReverse(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string,resume bool)(out PartialReverseInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""||digest==""{return out,fmt.Errorf("incomplete partial reverse adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){
  err=errors.Join(err,lock.Release())
  if err!=nil{out.Plan=nil;out.EvidenceComplete=false;out.Retained.Complete=false;out.Restored.Complete=false;out.Restored.Removed.Complete=false;out.Restored.Retained.Complete=false}
 }()
 return g.inspectPartialReverseLocked(ctx,c,p,digest,resume)
}

// Caller holds the common control lock.
func(g IntentGate)inspectPartialReverseLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string,resume bool)(out PartialReverseInspection,err error){
 j,e:=c.Journal.Load();if e!=nil{return out,e};if j==nil{return out,fmt.Errorf("pending partial reverse origin missing")}
 x,e:=control.RecordFingerprint(*j);if e!=nil{return out,e};if x!=digest{return out,fmt.Errorf("observed partial reverse origin changed")}
 if j.PartialRemoval==nil||resume!=(j.PartialRemoval.Reverse!=nil){return out,fmt.Errorf("partial reverse journal mode mismatch")}
 q,e:=DecodePartialRemoval(*j);if e!=nil{return out,e}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 fp,e:=p.Fingerprint();if e!=nil{return out,e};if fp!=q.Before.ProfileFingerprint||p.Name!=q.Before.Profile{return out,fmt.Errorf("partial reverse profile changed")}
 st,e:=g.Store.Load(boot);if e!=nil{return out,e};if st==nil{return out,fmt.Errorf("partial reverse prior missing")}
 committed,e:=runtime.Digest(*st);if e!=nil{return out,e}
 var plan control.PartialReversePlan
 if resume{
  if committed!=j.Identity.BeforeDigest{return out,fmt.Errorf("partial reverse prior changed")}
  plan=j.PartialRemoval.Reverse.Plan
 }else{plan,e=control.PlanPartialReverse(*j,committed);if e!=nil{return out,e}}
 read:=func()(control.PartialRemovalStageInspection,discovery.Snapshot,error){
  now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
  var stage control.PartialRemovalStageInspection;var e error
  if resume{stage,e=control.InspectPendingPartialReverseStage(ctx,g.Runner,*j)}else{stage,e=control.InspectPartialReverseStage(ctx,g.Runner,*j,committed,plan,nil)}
  if e!=nil{return stage,s,e}
  if e=partialRemovalNativeScope(q,s,now,stage.Plan.Ledger);e!=nil{return stage,s,e}
  a:=preflight.Audit(ctx,g.Runner,s,stage.Plan.Ledger,stage.Plan.Observed)
  if !a.Ready||!reflect.DeepEqual(a.LAN,q.Before.LAN){return stage,s,fmt.Errorf("partial reverse native audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return stage,s,fmt.Errorf("legacy hooks: %v",v)}
  return stage,s,ctx.Err()
 }
 stage,s,e:=read();if e!=nil{return out,e}
 out.ProofBoundary="retained_only"
 if resume&&j.Phase!="partial_reverse_rules"&&j.Phase!="partial_reverse_swap"{
  out.ProofBoundary="restored"
  out.Restored,e=g.verifyPartialRemovalRoutes(ctx,q,true,true);if e!=nil{return out,e}
  if !out.Restored.Complete{return out,fmt.Errorf("partial reverse restored proof incomplete")}
  out.Retained=out.Restored.Retained
 }else{out.Retained,e=g.verifyPartialRetained(ctx,q,s);if e!=nil{return out,e}}
 if !out.Retained.Complete{return out,fmt.Errorf("partial reverse retained proof incomplete")}
 next,s2,e:=read();if e!=nil{return out,e}
 if s2.ObservedAt<s.ObservedAt||!reflect.DeepEqual(stage,next)||!samePartialNative(s,s2,q.Before){return out,fmt.Errorf("partial reverse evidence changed")}
 boot,e=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e};if !reflect.DeepEqual(st,saved){return out,fmt.Errorf("partial reverse committed state changed")}
 pending,e:=c.Journal.Load();if e!=nil{return out,e};if pending==nil{return out,fmt.Errorf("partial reverse origin disappeared")}
 y,e:=control.RecordFingerprint(*pending);if e!=nil{return out,e};if y!=x{return out,fmt.Errorf("partial reverse origin changed")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Stage=stage;out.Plan=&plan;out.JournalFingerprint=x;out.EvidenceComplete=true
 return out,nil
}
