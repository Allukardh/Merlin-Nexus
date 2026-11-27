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
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type forwardGate struct{g IntentGate;p config.AdaptiveProfile;sample health.Sample}
func(g IntentGate)ExecuteForward(ctx context.Context,c control.Controller,p config.AdaptiveProfile,s health.Sample,resume bool)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return control.ForwardResult{},fmt.Errorf("incomplete forward adapters")}
 return c.Forward(ctx,g.Runner,forwardGate{g,p,s},resume)
}
func(t forwardGate)Prepare(ctx context.Context)(control.Record,error){return t.g.InspectForward(ctx,t.p,t.sample)}
func(t forwardGate)state(ctx context.Context,r control.Record)(runtime.Record,runtime.Record,error){
 a,b,e:=DecodeForward(r);if e!=nil{return a,b,e}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return a,b,e}
 if boot!=a.BootID{return a,b,runtime.ErrDifferentBoot}
 saved,e:=t.g.Store.Load(boot);if e!=nil{return a,b,e}
 if saved==nil{return a,b,fmt.Errorf("committed record missing")}
 x,e:=runtime.Digest(*saved);if e!=nil{return a,b,e}
 switch r.Phase{
 case "forward_release","forward_cleanup":if x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("intended record not committed")}
 case "forward_persist":if x!=r.Identity.BeforeDigest&&x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("unexpected persisted state")}
 default:if x!=r.Identity.BeforeDigest{return a,b,fmt.Errorf("prior state changed")}
 }
 fp,e:=t.p.Fingerprint();if e!=nil{return a,b,e}
 if fp!=b.ProfileFingerprint||t.g.Clock().Unix()<b.CommittedUnix{return a,b,fmt.Errorf("profile or clock changed")}
 return a,b,ctx.Err()
}
func(t forwardGate)Audit(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 now:=t.g.Clock().Unix()
 s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=b.IntentFingerprint{return fmt.Errorf("native intent changed")}
 audit:=preflight.Audit(ctx,t.g.Runner,s,live.Ledger,live.Observed)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,b.LAN){return fmt.Errorf("forward native audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 if len(s.Inventory.Hosts)!=len(b.Kernel.Assignments){return fmt.Errorf("host coverage changed")}
 hosts:=byIP(b.Kernel.Assignments)
 visible:=map[string]bool{}
 if s.NeighborsRead{for _,n:=range s.Neighbors{m,e:=normalizedMAC(n.MAC);if e==nil{visible[m]=true}}}
 var required []string
 for _,h:=range s.Inventory.Hosts{
  m,e:=normalizedMAC(h.MAC);v,ok:=hosts[h.IPv4]
  if e!=nil||!ok||v.MAC!=m||b.Preferred[h.IPv4]!=h.Interface{return fmt.Errorf("native host changed")}
  if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return e}
  if a.Preferred[h.IPv4]!=h.Interface{
   if !visible[m]{return fmt.Errorf("affected host not observed")}
   required=append(required,h.Interface)
   if e=routeverify.VerifyNativeIPv4(ctx,t.g.Runner,b.LAN.Interface,h.IPv4,t.g.Target4,h.Interface);e!=nil{return e}
  }
 }
 // The caller collects evidence before acquiring the lock. On a later
 // resume a fresh sample may corroborate the SAME immutable destination,
 // never alter its selected policy or saved counters.
 if t.sample.Result.FinishedAt<b.LastSampleUnix{return fmt.Errorf("sample predates forward proposal")}
 _,e=health.FreshRanking(t.p,t.sample,s,now,a.LastSampleUnix,health.DefaultMaxAgeSec,required)
 return e
}
func(t forwardGate)Verify(ctx context.Context,r control.Record)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 q:=routing.KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}
 for _,v:=range b.Projection.IPv6Targets{
  if a.Preferred[v.IPv4]==b.Preferred[v.IPv4]{continue}
  q.IPv6Targets=append(q.IPv6Targets,v);q.IPv4ExpectedEgress[v.IPv4]=b.Projection.IPv4ExpectedEgress[v.IPv4]
 }
 ev,e:=routeverify.Verify(ctx,t.g.Runner,q,b.LAN.Interface,t.g.Target4,t.g.Target6)
 if e!=nil||!ev.Complete{return fmt.Errorf("forward route verification incomplete: %v",e)}
 return nil
}
func(t forwardGate)Persist(ctx context.Context,r control.Record)error{
 _,b,e:=t.state(ctx,r);if e!=nil{return e}
 if e=t.Verify(ctx,r);e!=nil{return e}
 return t.g.Store.Save(b,b.BootID)
}

func(g IntentGate)ResumeForwardObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,s health.Sample,digest string)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return control.ForwardResult{},fmt.Errorf("incomplete forward adapters")}
 return c.ResumeForwardObserved(ctx,g.Runner,forwardGate{g,p,s},digest)
}
