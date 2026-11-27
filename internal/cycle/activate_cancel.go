package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
)

type initialCancellationGate struct{g IntentGate;p config.AdaptiveProfile;expected LifecycleInspection}
func(t initialCancellationGate)AuditCancellation(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 if r.Identity==nil||r.Activation==nil||t.expected.CommittedDigest!=r.Identity.BeforeDigest{return fmt.Errorf("initial cancellation prior observation mismatch")}
 gate:=activationGate{g:t.g,p:t.p,bootstrap:r.Identity.BeforeAbsent,expected:&t.expected}
 _,b,e:=gate.state(ctx,r);if e!=nil{return e}
 now:=t.g.Clock().Unix()
 s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=b.IntentFingerprint{return fmt.Errorf("initial cancellation intent changed")}
 audit:=preflight.Audit(ctx,t.g.Runner,s,live.Ledger,live.Observed)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,b.LAN){return fmt.Errorf("initial cancellation native audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 if e=activationInventory(s,b);e!=nil{return e}
 // No network measurement or rank. Re-read native intent/rules/LAN evidence
 // and committed state after auditing the detached objects.
 now=t.g.Clock().Unix()
 next:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if !freshIntent(next,now)||next.IntentFingerprint!=s.IntentFingerprint||next.Rules4!=s.Rules4||next.Rules6!=s.Rules6||next.WAN4.Raw!=s.WAN4.Raw||next.WAN6.Raw!=s.WAN6.Raw{return fmt.Errorf("native evidence changed during cancellation")}
 if e=activationInventory(next,b);e!=nil{return e}
 _,_,e=gate.state(ctx,r);return e
}

// CancelInitial requires an explicit caller and a current inspected journal.
// It leaves native selection unchanged, and never acknowledges events.
func(g IntentGate)CancelInitial(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection)(control.CancellationResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""{return control.CancellationResult{},fmt.Errorf("incomplete initial cancellation adapters")}
 if expected.BootID==""||expected.IntentFingerprint==""||expected.PendingDigest==""||expected.Proposal.ApplyEnabled||(expected.PendingPhase!="activate_prepare"&&expected.PendingPhase!="activate_cancel"){return control.CancellationResult{},fmt.Errorf("explicit pre-guard cancellation observation required")}
 return c.CancelInitial(ctx,g.Runner,initialCancellationGate{g:g,p:p,expected:expected},expected.PendingDigest)
}
