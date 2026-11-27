package cycle

import(
 "context"
 "errors"
 "fmt"
 "reflect"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// MetadataGate can only commit changes that need no kernel writes. It
// recomputes the plan under lock instead of trusting a caller-supplied plan.
type MetadataGate struct{
 Runner systemio.Runner
 Files systemio.FileReader
 Store runtime.Store
 Hooks string
 Clock func()time.Time
}
func(g MetadataGate)Commit(ctx context.Context,c control.Controller,p config.AdaptiveProfile,sample health.Sample)(IntentPlan,error){return g.commitBound(ctx,c,p,sample,nil)}
func(g MetadataGate)commitBound(ctx context.Context,c control.Controller,p config.AdaptiveProfile,sample health.Sample,bound *IntentPlan)(out IntentPlan,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""{return out,fmt.Errorf("incomplete metadata adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 j,e:=c.Journal.Load();if e!=nil{return out,errors.Join(control.ErrRecoveryRequired,e)}
 if j!=nil{return out,control.ErrRecoveryRequired}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e}
 if prior==nil{return out,fmt.Errorf("no committed intent")}
 if bound!=nil&&!reflect.DeepEqual(*prior,bound.Before){return out,fmt.Errorf("bound metadata prior changed")}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 check:=func()(discovery.Snapshot,error){
  now:=g.Clock().Unix()
  s:=discovery.Read(ctx,g.Runner,g.Files,now)
  if !freshIntent(s,now){return s,fmt.Errorf("incomplete discovery")}
  removed,_,e:=intentRemovalScope(*prior,s);if e!=nil{return s,e}
  if removed{return s,fmt.Errorf("removal requires a dedicated lifecycle contract")}
  if bound!=nil{for _,h:=range s.Inventory.Hosts{if e:=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return s,e}}}
  a:=preflight.Audit(ctx,g.Runner,s,prior.Kernel.Ledger,prior.Kernel.Chains)
  if !a.Ready||!reflect.DeepEqual(a.LAN,prior.LAN){return s,fmt.Errorf("native metadata audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return s,fmt.Errorf("legacy hooks: %v",v)}
  d:=firewall.Driver{Runner:g.Runner}
  for _,ch:=range prior.Kernel.Chains{
   o,e:=d.Inspect(ctx,ch);if e!=nil||!o.Complete||!o.Attached||!o.First{return s,fmt.Errorf("committed chain drift: %s",ch.Name)}
  }
  return s,nil
 }
 current,e:=check();if e!=nil{return out,e}
 if current.IntentFingerprint==prior.IntentFingerprint&&fp==prior.ProfileFingerprint{return out,fmt.Errorf("no explicit metadata change")}
 out,e=PrepareIntent(p,boot,*prior,sample,current,prior.LAN,g.Clock().Unix())
 if e!=nil{return out,e}
 if out.Action!="metadata_only"||out.After==nil||!reflect.DeepEqual(out.After.Kernel,prior.Kernel)||!reflect.DeepEqual(out.After.Projection,prior.Projection){return out,fmt.Errorf("metadata-only commit requires unchanged complete policy")}
 if bound!=nil&&!sameIntentProposal(*bound,out){return out,fmt.Errorf("bound metadata proposal changed")}
 // Recheck ownership, source fingerprint, sample freshness and prior
 // record immediately before the atomic state write. No probing under lock.
 current,e=check();if e!=nil{return out,e}
 again,e:=PrepareIntent(p,boot,*prior,sample,current,prior.LAN,g.Clock().Unix());if e!=nil{return out,e}
 if again.Action!="metadata_only"||again.After==nil{return out,fmt.Errorf("metadata plan changed")}
 expected:=*out.After;expected.CommittedUnix=again.After.CommittedUnix
 if !reflect.DeepEqual(expected,*again.After){return out,fmt.Errorf("metadata evidence changed")}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e}
 if saved==nil||!reflect.DeepEqual(*saved,*prior){return out,fmt.Errorf("committed metadata changed")}
 if e=ctx.Err();e!=nil{return out,e}
 if bound!=nil{if !sameIntentProposal(*bound,again){return out,fmt.Errorf("bound metadata proposal changed")};again=*bound}
 if e=g.Store.Save(*again.After,boot);e!=nil{return out,e}
 out=again;out.Action="metadata_committed"
 return out,nil
}
