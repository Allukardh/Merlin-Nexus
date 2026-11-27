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
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type IdleResult struct{
 Action string `json:"action"`
 State *runtime.Record `json:"state,omitempty"`
 ApplyEnabled bool `json:"apply_enabled"`
}
// EnterIdle records an explicitly empty selection with no owned kernel
// policy. It cannot remove an established policy or activate devices.
// No health probe, ranking, rule/jump mutation or journal creation.
func(g MetadataGate)EnterIdle(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(out IdleResult,err error){
 out.Action="blocked"
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""{return out,fmt.Errorf("incomplete idle adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 j,e:=c.Journal.Load();if e!=nil||j!=nil{return out,errors.Join(control.ErrRecoveryRequired,e)}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e}
 if prior!=nil&&!prior.Idle{return out,fmt.Errorf("existing policy requires explicit release")}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 check:=func()(discovery.Snapshot,firewall.LAN,error){
  now:=g.Clock().Unix()
  s:=discovery.Read(ctx,g.Runner,g.Files,now)
  if !freshIntent(s,now)||s.Inventory.IntentStatus!=inventory.IntentZero||len(s.Inventory.VPNRules)==0||len(s.Inventory.Hosts)!=0{return s,firewall.LAN{},fmt.Errorf("explicit zero intent not verified")}
  a:=preflight.Audit(ctx,g.Runner,s,kernelrules.Ledger{},nil)
  if !a.Ready{return s,a.LAN,fmt.Errorf("idle native audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return s,a.LAN,fmt.Errorf("legacy hooks: %v",v)}
  return s,a.LAN,nil
 }
 s,lan,e:=check();if e!=nil{return out,e}
 now:=g.Clock().Unix()
 if prior!=nil&&(prior.CommittedUnix>now||!reflect.DeepEqual(prior.LAN,lan)){return out,fmt.Errorf("idle LAN or clock changed")}
 s2,lan2,e:=check();if e!=nil{return out,e}
 if s.IntentFingerprint!=s2.IntentFingerprint||!reflect.DeepEqual(lan,lan2){return out,fmt.Errorf("idle evidence changed")}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e}
 if !reflect.DeepEqual(saved,prior){return out,fmt.Errorf("idle state changed")}
 if e=ctx.Err();e!=nil{return out,e}
 if prior!=nil&&prior.IntentFingerprint==s.IntentFingerprint&&prior.ProfileFingerprint==fp{out.Action="idle_unchanged";out.State=prior;return out,nil}
 next:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:s.IntentFingerprint,CommittedUnix:now,Profile:p.Name,ProfileFingerprint:fp,LAN:lan,Idle:true}
 if e=g.Store.Save(next,boot);e!=nil{return out,e}
 out.Action="idle_committed";out.State=&next
 return out,nil
}
