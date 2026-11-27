package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type activationGate struct{g IntentGate;p config.AdaptiveProfile;sample health.Sample;bootstrap bool;expected *LifecycleInspection}
func(g IntentGate)Activate(ctx context.Context,c control.Controller,p config.AdaptiveProfile,s health.Sample,resume bool)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.ForwardResult{},fmt.Errorf("incomplete activation adapters")}
 return c.Activate(ctx,g.Runner,activationGate{g:g,p:p,sample:s},resume)
}
// ActivateObserved binds the idle activation specialist to the worker's
// original lifecycle observation. No fallback to an unbound executor.
func(g IntentGate)ActivateObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,s health.Sample,resume bool,expected LifecycleInspection)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.ForwardResult{},fmt.Errorf("incomplete activation adapters")}
 if expected.BootID==""||expected.IntentFingerprint==""||expected.CommittedDigest==""||expected.Proposal.ApplyEnabled{return control.ForwardResult{},fmt.Errorf("idle activation observation required")}
 gate:=activationGate{g:g,p:p,sample:s,expected:&expected}
 if resume{
  if expected.Proposal.Action!="recover_activation"||expected.PendingPhase==""||expected.PendingDigest==""{return control.ForwardResult{},fmt.Errorf("pending idle activation observation required")}
  return c.ResumeActivationObserved(ctx,g.Runner,gate,expected.PendingDigest)
 }
 if expected.Proposal.Action!="plan_activation"||expected.PendingPhase!=""||expected.PendingDigest!=""{return control.ForwardResult{},fmt.Errorf("new idle activation observation required")}
 return c.Activate(ctx,g.Runner,gate,false)
}

func(t activationGate)Prepare(ctx context.Context)(control.Record,error){
 if t.bootstrap{return t.g.InspectBootstrap(ctx,t.p,t.sample,t.expected)}
 r,e:=t.g.InspectActivation(ctx,t.p,t.sample);if e!=nil{return r,e}
 if t.expected!=nil{
  a,b,e:=DecodeActivation(r);if e!=nil{return r,e}
  if t.expected.BootID!=b.BootID||t.expected.IntentFingerprint!=b.IntentFingerprint||t.expected.CommittedDigest!=r.Identity.BeforeDigest||t.expected.CommittedIntentFingerprint!=a.IntentFingerprint||!reflect.DeepEqual(t.expected.LAN,b.LAN){return r,fmt.Errorf("idle activation differs from observed prior or native evidence")}
 }
 return r,nil
}
func(t activationGate)state(ctx context.Context,r control.Record)(runtime.Record,runtime.Record,error){
 a,b,e:=decodeInitial(r,t.bootstrap);if e!=nil{return a,b,e}
 if t.expected!=nil&&(t.expected.BootID!=b.BootID||t.expected.IntentFingerprint!=b.IntentFingerprint||!reflect.DeepEqual(t.expected.LAN,b.LAN)){return a,b,fmt.Errorf("initial policy differs from observed boot, intent or LAN")}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return a,b,e}
 if boot!=b.BootID{return a,b,runtime.ErrDifferentBoot}
 saved,e:=t.g.Store.Load(boot);if e!=nil{return a,b,e}
 var x string
 if saved!=nil{x,e=runtime.Digest(*saved);if e!=nil{return a,b,e}}else if !t.bootstrap{return a,b,fmt.Errorf("committed record missing")}
 switch r.Phase{
 case "activate_release","activate_cleanup":if x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("intended record not committed")}
 case "activate_persist":if x!=r.Identity.BeforeDigest&&x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("unexpected persisted state")}
 default:if x!=r.Identity.BeforeDigest{return a,b,fmt.Errorf("prior state changed")}
 }
 fp,e:=t.p.Fingerprint();if e!=nil{return a,b,e}
 if fp!=b.ProfileFingerprint||t.g.Clock().Unix()<b.CommittedUnix{return a,b,fmt.Errorf("profile or clock changed")}
 return a,b,ctx.Err()
}
func(t activationGate)Audit(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 now:=t.g.Clock().Unix()
 s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=b.IntentFingerprint{return fmt.Errorf("native intent changed")}
 audit:=preflight.Audit(ctx,t.g.Runner,s,live.Ledger,live.Observed)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,b.LAN){return fmt.Errorf("activation native audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 if e=activationInventory(s,b);e!=nil{return e}
 var required []string
 for _,v:=range b.Kernel.Assignments{
  required=append(required,v.Destination)
  if e=routeverify.VerifyNativeIPv4(ctx,t.g.Runner,b.LAN.Interface,v.IP,t.g.Target4,v.Destination);e!=nil{return e}
 }
 if !t.bootstrap&&t.sample.Snapshot.ObservedAt<=a.CommittedUnix{return fmt.Errorf("sample predates idle commit")}
 // The caller collects evidence before acquiring the lock. On a later
 // resume a fresh sample may corroborate the SAME immutable destination,
 // never alter its selected policy or saved counters.
 if t.sample.Result.FinishedAt<b.LastSampleUnix{return fmt.Errorf("sample predates activation proposal")}
 _,e=health.FreshRanking(t.p,t.sample,s,now,a.LastSampleUnix,health.DefaultMaxAgeSec,required)
 return e
}
func(t activationGate)Verify(ctx context.Context,r control.Record)error{
 _,b,e:=t.state(ctx,r);if e!=nil{return e}
 ev,e:=routeverify.Verify(ctx,t.g.Runner,b.Projection,b.LAN.Interface,t.g.Target4,t.g.Target6)
 if e!=nil||!ev.Complete{return fmt.Errorf("activation route verification incomplete: %v",e)}
 return nil
}
func(t activationGate)Persist(ctx context.Context,r control.Record)error{
 _,b,e:=t.state(ctx,r);if e!=nil{return e}
 if e=t.Verify(ctx,r);e!=nil{return e}
 return t.g.Store.Save(b,b.BootID)
}
