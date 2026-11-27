package cycle
import(
 "context"
 "fmt"
 "reflect"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func PrepareBootstrap(p config.AdaptiveProfile,boot string,sample health.Sample,s discovery.Snapshot,lan firewall.LAN,now int64)(control.Record,error){
 var out control.Record
 if !freshIntent(s,now)||s.Inventory.IntentStatus!=inventory.IntentSelected||len(s.Inventory.Hosts)==0{return out,fmt.Errorf("selected bootstrap inventory required")}
 if e:=(kernelrules.Ledger{}).Verify(s.Rules4,s.Rules6);e!=nil{return out,e}
 q,e:=Prepare(p,boot,nil,sample,s,lan,now);if e!=nil{return out,e}
 if q.Action!="bootstrap"||q.After==nil{return out,fmt.Errorf("bootstrap base paths not verified")}
 if e=activationInventory(s,*q.After);e!=nil{return out,e}
 return initialRecord(nil,*q.After)
}
// InspectBootstrap never creates a synthetic idle record. Caller supplies
// observed absent state; execution repeats this under the control lock.
func(g IntentGate)InspectBootstrap(ctx context.Context,p config.AdaptiveProfile,sample health.Sample,expected *LifecycleInspection)(control.Record,error){
 var out control.Record
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""||g.Target4==""||g.Target6==""{return out,fmt.Errorf("incomplete bootstrap adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 st,e:=g.Store.Load(boot);if e!=nil{return out,e};if st!=nil{return out,fmt.Errorf("bootstrap requires absent committed record")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if expected!=nil&&(expected.BootID!=boot||expected.IntentFingerprint!=s.IntentFingerprint||expected.CommittedDigest!=""||expected.PendingPhase!=""||expected.Proposal.Action!="plan_bootstrap"||expected.Proposal.ApplyEnabled){return out,fmt.Errorf("bootstrap observation changed")}
 audit:=preflight.Audit(ctx,g.Runner,s,kernelrules.Ledger{},nil)
 if !audit.Ready{return out,fmt.Errorf("bootstrap native audit: %v",audit.Issues)}
 if expected!=nil&&!reflect.DeepEqual(expected.LAN,audit.LAN){return out,fmt.Errorf("bootstrap LAN changed after observation")}
 if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return out,fmt.Errorf("legacy hooks: %v",v)}
 out,e=PrepareBootstrap(p,boot,sample,s,audit.LAN,now);if e!=nil{return out,e}
 b,e:=DecodeBootstrap(out);if e!=nil{return out,e}
 for _,v:=range b.Kernel.Assignments{if e=routeverify.VerifyNativeIPv4(ctx,g.Runner,b.LAN.Interface,v.IP,g.Target4,v.Destination);e!=nil{return out,e}}
 return out,ctx.Err()
}
func(g IntentGate)Bootstrap(ctx context.Context,c control.Controller,p config.AdaptiveProfile,s health.Sample,resume bool,expected LifecycleInspection)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""||g.Target4==""||g.Target6==""{return control.ForwardResult{},fmt.Errorf("incomplete bootstrap adapters")}
 if expected.BootID==""||expected.IntentFingerprint==""||expected.Proposal.ApplyEnabled{return control.ForwardResult{},fmt.Errorf("bootstrap observation required")}
 if (!resume&&expected.Proposal.Action!="plan_bootstrap")||(resume&&expected.Proposal.Action!="recover_bootstrap"){return control.ForwardResult{},fmt.Errorf("bootstrap action mismatch")}
 gate:=activationGate{g:g,p:p,sample:s,bootstrap:true,expected:&expected}
 if resume{
  if expected.PendingPhase==""||expected.PendingDigest==""{return control.ForwardResult{},fmt.Errorf("pending bootstrap observation required")}
  return c.ResumeActivationObserved(ctx,g.Runner,gate,expected.PendingDigest)
 }
 if expected.PendingPhase!=""||expected.PendingDigest!=""{return control.ForwardResult{},fmt.Errorf("new bootstrap cannot use pending observation")}
 return c.Activate(ctx,g.Runner,gate,false)
}
