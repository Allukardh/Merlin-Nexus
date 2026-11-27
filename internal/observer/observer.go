// Package observer binds the strict read-only observations and volatile
// persistence contract to the kernelbackend. No preview command invokes it.
package observer

import(
 "context"
 "fmt"
 "reflect"
 "sort"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/ipv6"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type Observer struct{
 Runner systemio.Runner
 Files systemio.FileReader
 Store runtime.Store
 Hooks string
 Clock func()time.Time
 Before,After runtime.Record
 Sample health.Sample
 Profile config.AdaptiveProfile
 Target4,Target6 string
}
var _ kernelbackend.Observer=(*Observer)(nil)
func(o *Observer) now()int64{return o.Clock().Unix()}
func(o *Observer) validate()error{
 if o.Runner==nil||o.Files==nil||o.Clock==nil||o.Hooks==""||o.Store.Path==""{return fmt.Errorf("incomplete observation adapters")}
 if e:=o.Before.Validate();e!=nil{return fmt.Errorf("before: %w",e)}
 if e:=o.After.Validate();e!=nil{return fmt.Errorf("after: %w",e)}
 fp,e:=o.Profile.Fingerprint();if e!=nil{return e}
 if (o.After.ProfileFingerprint!=""&&o.After.ProfileFingerprint!=fp)||(o.Before.ProfileFingerprint!=""&&o.Before.ProfileFingerprint!=fp){return fmt.Errorf("profile fingerprint mismatch")}
 if o.Before.BootID!=o.After.BootID||o.Before.IntentFingerprint!=o.After.IntentFingerprint||
 o.After.LastSampleUnix!=o.Sample.Result.FinishedAt||o.After.LastSampleUnix<=o.Before.LastSampleUnix||
 o.After.Profile!=o.Profile.Name||!reflect.DeepEqual(o.Before.LAN,o.After.LAN){return fmt.Errorf("incompatible state transition")}
 return nil
}
func(o *Observer) boot()error{
 id,e:=runtime.BootID(o.Files);if e!=nil{return e}
 if id!=o.Before.BootID{return runtime.ErrDifferentBoot};return nil
}
func(o *Observer) snapshot(ctx context.Context)(discovery.Snapshot,error){
 s:=discovery.Read(ctx,o.Runner,o.Files,o.now())
 if !s.ObservationComplete||s.IntentFingerprint!=o.After.IntentFingerprint{return s,fmt.Errorf("discovery incomplete or current intent changed")}
 return s,nil
}
func hostsMatch(s discovery.Snapshot,st runtime.Record)bool{
 if len(s.Inventory.Hosts)!=len(st.Kernel.Assignments){return false}
 byIP:=map[string]string{}
 for _,h:=range s.Inventory.Hosts{byIP[h.IPv4]=h.MAC}
 for _,a:=range st.Kernel.Assignments{if byIP[a.IP]!=a.MAC{return false}}
 return true
}
func required(st runtime.Record,affected map[string]bool)[]string{
 m:=map[string]bool{};for _,a:=range st.Kernel.Assignments{if affected[a.IP]{m[a.Destination]=true}}
 var out []string;for n:=range m{out=append(out,n)};sort.Strings(out);return out
}
func(o *Observer) staged()([]firewall.Chain,error){
 p,e:=firewall.Build(o.Before.Projection,o.After.Projection,o.After.LAN,o.After.Kernel.Slot);if e!=nil{return nil,e}
 a:=append([]firewall.Chain{},o.Before.Kernel.Chains...)
 a=append(a,p.Final...);a=append(a,p.Temporary...)
 return a,nil
}
func(o *Observer) Preflight(ctx context.Context,t routing.Transition)error{return o.preflight(ctx,t,false)}

// PreflightUnchanged validates an evaluation-only cycle without allowing any detached or temporary chains.
func(o *Observer) PreflightUnchanged(ctx context.Context,t routing.Transition)error{
 if !reflect.DeepEqual(o.Before.Kernel,o.After.Kernel)||!reflect.DeepEqual(o.Before.Projection,o.After.Projection){return fmt.Errorf("not an unchanged kernel policy")}
 return o.preflight(ctx,t,true)
}
func(o *Observer) preflight(ctx context.Context,t routing.Transition,unchanged bool)error{
 if e:=o.validate();e!=nil{return e}
 if e:=o.boot();e!=nil{return e}
 if t.IntentFingerprint!=o.After.IntentFingerprint||!reflect.DeepEqual(t.Previous,o.Before.Kernel.Assignments)||!reflect.DeepEqual(t.Desired,o.After.Kernel.Assignments){return fmt.Errorf("transition differs from verified state")}
 current,e:=o.Store.Load(o.Before.BootID);if e!=nil{return e}
 if current==nil{
  if o.Before.Kernel.Slot!=""||len(o.Before.Kernel.Assignments)!=0{return fmt.Errorf("prior committed record missing")}
 }else if !reflect.DeepEqual(*current,o.Before){return fmt.Errorf("committed record changed")}
 s,e:=o.snapshot(ctx);if e!=nil{return e}
 if !hostsMatch(s,o.After){return fmt.Errorf("managed device identities changed")}
 allowed:=o.Before.Kernel.Chains
 if !unchanged{allowed,e=o.staged();if e!=nil{return e}}
 a:=preflight.Audit(ctx,o.Runner,s,o.Before.Kernel.Ledger,allowed)
 if !a.Ready||!reflect.DeepEqual(a.LAN,o.After.LAN){return fmt.Errorf("native preflight or connected scope changed: %v",a.Issues)}
 if unchanged{
  d:=firewall.Driver{Runner:o.Runner}
  for _,c:=range allowed{obs,err:=d.Inspect(ctx,c);if err!=nil||!obs.Complete||!obs.Attached||!obs.First{return fmt.Errorf("unchanged policy chain drift: %s",c.Name)}}
 }
 if issues:=doctor.LegacyHooks(o.Files,o.Hooks);len(issues)!=0{return fmt.Errorf("legacy hook audit: %v",issues)}
 affected:=affectedIPs(o.Before.Projection,o.After.Projection)
 if _,e=health.FreshRanking(o.Profile,o.Sample,s,o.now(),o.Before.LastSampleUnix,health.DefaultMaxAgeSec,required(o.After,affected));e!=nil{return e}
 // For changed devices, require a current usable neighbor before entering
 // the critical section. The unchanged policy remains under exact ledger
 // and chain checks without asserting its path is reachable.
 visible:=map[string]bool{}
 if s.NeighborsRead{for _,n:=range s.Neighbors{visible[n.MAC]=true}}
 for _,a:=range o.After.Kernel.Assignments{if affected[a.IP]&&!visible[a.MAC]{return fmt.Errorf("affected device currently unobserved: %s",a.IP)}}
 return o.verifyAffected(ctx,o.Before,s,true)
}
func(o *Observer) record(st kernelbackend.State)(runtime.Record,error){
 if reflect.DeepEqual(st,o.After.Kernel){return o.After,nil}
 if reflect.DeepEqual(st,o.Before.Kernel){return o.Before,nil}
 return runtime.Record{},fmt.Errorf("unrecognized kernel state")
}
func(o *Observer) Verify(ctx context.Context,st kernelbackend.State)error{
 rec,e:=o.record(st);if e!=nil{return e}
 if e=o.boot();e!=nil{return e}
 s,e:=o.snapshot(ctx);if e!=nil{return e}
 if e=rec.Kernel.Ledger.Verify(s.Rules4,s.Rules6);e!=nil{return e}
 return o.verifyAffected(ctx,rec,s,reflect.DeepEqual(st,o.Before.Kernel)&&!reflect.DeepEqual(st,o.After.Kernel))
}
func(o *Observer) Persist(ctx context.Context,st kernelbackend.State)error{
 if e:=ctx.Err();e!=nil{return e}
 rec,e:=o.record(st);if e!=nil{return e}
 if e=o.boot();e!=nil{return e}
 // Preserve exact prior counters/timestamp on rollback; use the previously
 // prepared record for commit. The backend holds the shared control lock.
 return o.Store.Save(rec,rec.BootID)
}

type pathSpec struct{
 Target ipv6.Target
 IPv4Egress string
 Override string
}
func specs(p routing.KernelProjection)map[string]pathSpec{
 out:=map[string]pathSpec{}
 for _,t:=range p.IPv6Targets{out[t.IPv4]=pathSpec{t,p.IPv4ExpectedEgress[t.IPv4],p.IPv4Overrides[t.IPv4]}}
 return out
}
func affectedIPs(old,next routing.KernelProjection)map[string]bool{
 a,b:=specs(old),specs(next);out:=map[string]bool{}
 for ip,s:=range a{if v,ok:=b[ip];!ok||v!=s{out[ip]=true}}
 for ip,s:=range b{if v,ok:=a[ip];!ok||v!=s{out[ip]=true}}
 return out
}
func scopeProjection(p routing.KernelProjection,affected map[string]bool,skip func(ipv6.Target)bool)routing.KernelProjection{
 out:=routing.KernelProjection{IPv4ExpectedEgress:map[string]string{},IPv4Overrides:map[string]string{}}
 for _,t:=range p.IPv6Targets{
  if !affected[t.IPv4]||(skip!=nil&&skip(t)){continue}
  out.IPv6Targets=append(out.IPv6Targets,t)
  out.IPv4ExpectedEgress[t.IPv4]=p.IPv4ExpectedEgress[t.IPv4]
  if v,ok:=p.IPv4Overrides[t.IPv4];ok{out.IPv4Overrides[t.IPv4]=v}
 }
 return out
}
func(o *Observer) verifyAffected(ctx context.Context,rec runtime.Record,s discovery.Snapshot,allowStructuralDown bool)error{
 affected:=affectedIPs(o.Before.Projection,o.After.Projection)
 p:=scopeProjection(rec.Projection,affected,func(t ipv6.Target)bool{
  // This exception restores policy ownership, not connectivity. Never
  // waive verification of the new destination, or accept mere ICMP loss.
  return allowStructuralDown&&health.StructuralDown(o.Sample.Snapshot,s,t.Destination)
 })
 if len(p.IPv6Targets)==0{return nil}
 ev,e:=routeverify.Verify(ctx,o.Runner,p,rec.LAN.Interface,o.Target4,o.Target6)
 if e!=nil||!ev.Complete{return fmt.Errorf("affected effective-route simulation incomplete: %v",e)}
 return nil
}

func(o *Observer) RecoveryIdentity(ctx context.Context)(*control.RecoveryIdentity,error){
 if err:=ctx.Err();err!=nil{return nil,err}
 if err:=o.validate();err!=nil{return nil,err}
 if err:=o.boot();err!=nil{return nil,err}
 current,err:=o.Store.Load(o.Before.BootID);if err!=nil{return nil,err}
 id:=&control.RecoveryIdentity{BootID:o.Before.BootID,BeforeAbsent:current==nil}
 if current==nil{
  if o.Before.Kernel.Slot!=""||len(o.Before.Kernel.Assignments)!=0{return nil,fmt.Errorf("prior committed state missing")}
 }else{
  if !reflect.DeepEqual(*current,o.Before){return nil,fmt.Errorf("prior committed state changed")}
  id.BeforeDigest,err=runtime.Digest(*current);if err!=nil{return nil,err}
 }
 id.AfterDigest,err=runtime.Digest(o.After);if err!=nil{return nil,err}
 return id,id.Validate()
}
