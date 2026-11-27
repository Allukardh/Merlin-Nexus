package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type IntentDispatchResult struct{
 Mode string `json:"mode"`
 Complete bool `json:"complete"`
}
// Comparison permits only a later proposal clock and the associated
// actual-switch timestamp. The original immutable record is persisted.
func sameIntentProposal(a,b IntentPlan)bool{
 if a.After==nil||b.After==nil||!reflect.DeepEqual(a.Before,b.Before)||a.Action!=b.Action||a.ProfileChanged!=b.ProfileChanged||!reflect.DeepEqual(a.Changes,b.Changes)||!reflect.DeepEqual(a.Blockers,b.Blockers)||b.After.CommittedUnix<a.After.CommittedUnix{return false}
 x:=*a.After;x.CommittedUnix=b.After.CommittedUnix
 x.Decisions=map[string]decision.AdaptiveState{}
 for ip,v:=range a.After.Decisions{x.Decisions[ip]=v}
 for _,c:=range a.Changes{if c.Kind=="preference_changed"&&c.OldDestination!=c.NewDestination{v:=x.Decisions[c.IP];v.LastSwitchUnix=b.After.CommittedUnix;x.Decisions[c.IP]=v}}
 return reflect.DeepEqual(x,*b.After)
}
type boundForwardGate struct{forwardGate;record control.Record}
func(t boundForwardGate)Prepare(ctx context.Context)(control.Record,error){
 var zero control.Record
 fresh,e:=t.forwardGate.Prepare(ctx);if e!=nil{return zero,e}
 a,b,e:=DecodeForward(t.record);if e!=nil{return zero,e}
 x,y,e:=DecodeForward(fresh);if e!=nil{return zero,e}
 if !reflect.DeepEqual(a,x)||y.CommittedUnix<b.CommittedUnix{return zero,fmt.Errorf("bound forward prior changed")}
 b.CommittedUnix=y.CommittedUnix
 // Decoded map is private; no mutation of immutable raw payload.
 for ip,v:=range b.Decisions{if a.Preferred[ip]!=b.Preferred[ip]{v.LastSwitchUnix=y.CommittedUnix;b.Decisions[ip]=v}}
 if !reflect.DeepEqual(b,y)||!reflect.DeepEqual(t.record.Firewall,fresh.Firewall)||!reflect.DeepEqual(t.record.Transition,fresh.Transition){return zero,fmt.Errorf("bound forward proposal changed")}
 return t.record,nil
}
// ExecuteIntent selects exactly one eligible specialist before mutation.
// Failure of that specialist never triggers a different execution path.
func(g IntentGate)ExecuteIntent(ctx context.Context,c control.Controller,p config.AdaptiveProfile,sample health.Sample,expected LifecycleInspection)(out IntentDispatchResult,err error){
 if g.Target4==""||g.Target6==""||expected.PendingPhase!=""||expected.CommittedDigest==""||(expected.Proposal.Action!="plan_intent"&&expected.Proposal.Action!="plan_profile"){return out,fmt.Errorf("explicit intent dispatch evidence required")}
 i,e:=g.MetadataGate.InspectLifecycle(ctx,c,p);if e!=nil{return out,e}
 if !reflect.DeepEqual(i,expected){return out,fmt.Errorf("intent dispatch observation changed")}
 prior,e:=g.Store.Load(i.BootID);if e!=nil{return out,e};if prior==nil||prior.Idle{return out,fmt.Errorf("active prior required")}
 digest,e:=runtime.Digest(*prior);if e!=nil{return out,e};if digest!=i.CommittedDigest{return out,fmt.Errorf("prior digest changed")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=i.IntentFingerprint{return out,fmt.Errorf("native intent changed")}
 // Defense in depth: even if a lifecycle observation was classified
 // incorrectly, generic dispatch may never own a removal.
 removed,_,e:=intentRemovalScope(*prior,s);if e!=nil{return out,e}
 if removed{return out,fmt.Errorf("removal requires a dedicated lifecycle contract")}
 for _,h:=range s.Inventory.Hosts{if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return out,e}}
 plan,e:=PrepareIntent(p,i.BootID,*prior,sample,s,prior.LAN,now);if e!=nil{return out,e}
 if plan.After==nil{return out,fmt.Errorf("intent plan blocked: %v",plan.Blockers)}
 if plan.Action=="metadata_only"{
  out.Mode="metadata"
  v,e:=g.MetadataGate.commitBound(ctx,c,p,sample,&plan)
  out.Complete=e==nil&&v.Action=="metadata_committed";return out,e
 }
 if expected.Proposal.Action!="plan_intent"||plan.ProfileChanged{return out,fmt.Errorf("policy/profile change requires separate reconciliation")}
 o:=&intentObserver{g:g,p:p,sample:sample,plan:plan}
 // Eligibility check is pure. Do not use an execution error to select
 // forward convergence.
 if e=o.ValidateIntentTransition(o.transition());e==nil{
  out.Mode="rollback_capable"
  v,e:=kernelbackend.Run(ctx,c,g.Runner,firewall.Driver{Runner:g.Runner},o,kernelbackend.Request{Transition:o.transition(),Prior:prior.Kernel,OldProjection:prior.Projection,NewProjection:plan.After.Projection,LAN:prior.LAN})
  out.Complete=e==nil&&v.Committed&&!v.RecoveryRequired&&!v.GuardMayRemain;return out,e
 }
 // Forward scope is deliberately narrower than arbitrary unsupported
 // intent changes; validateForwardPair refuses mixed membership/overlay.
 if e=validateForwardPair(plan.Before,*plan.After);e!=nil{return out,e}
 r,e:=g.InspectForward(ctx,p,sample);if e!=nil{return out,e}
 a,b,e:=DecodeForward(r);if e!=nil{return out,e}
 fresh:=plan;fresh.Before=a;fresh.After=&b
 if !sameIntentProposal(plan,fresh){return out,fmt.Errorf("forward inspection differs from selected proposal")}
 out.Mode="forward_only"
 v,e:=c.Forward(ctx,g.Runner,boundForwardGate{forwardGate{g,p,sample},r},false)
 out.Complete=e==nil&&v.Committed&&v.Complete;return out,e
}
