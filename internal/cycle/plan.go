// Package cycle prepares a complete cycle without mutating state or kernel.
// A separate executor must hold the shared control lock and revalidate it.
package cycle

import (
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type Prepared struct {
 Action string `json:"action"`
 Decisions routing.Plan `json:"decisions"`
 Before runtime.Record `json:"before"`
 After *runtime.Record `json:"after,omitempty"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func byIP(a []routing.Assignment)map[string]routing.Assignment{
 m:=map[string]routing.Assignment{};for _,v:=range a{m[v.IP]=v};return m
}
// Prepare handles a stable inventory and verified path sample. First use
// explicitly establishes the Director base, not an inferred live route.
// Intent/profile changes are separate operations, not implicit switches.
func Prepare(p config.AdaptiveProfile,boot string,prior *runtime.Record,sample health.Sample,current discovery.Snapshot,lan firewall.LAN,now int64)(Prepared,error){
 out:=Prepared{Action:"blocked",Decisions:routing.Plan{Profile:p.Name,Simulation:true}}
 if current.Inventory.IntentStatus==inventory.IntentZero{return out,fmt.Errorf("explicit zero selection requires idle lifecycle")}
 before:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:current.IntentFingerprint,CommittedUnix:now,Profile:p.Name,LAN:lan}
 fingerprint,e:=p.Fingerprint();if e!=nil{return out,e}
 if prior!=nil{
  before=*prior
  if before.Idle{return out,fmt.Errorf("idle state requires explicit activation")}
  if before.BootID!=boot{return out,runtime.ErrDifferentBoot}
  if before.IntentFingerprint!=current.IntentFingerprint||before.Profile!=p.Name||(before.ProfileFingerprint!=""&&before.ProfileFingerprint!=fingerprint)||!reflect.DeepEqual(before.LAN,lan){return out,fmt.Errorf("inventory/profile/LAN change requires explicit reconciliation")}
  if before.CommittedUnix>now{return out,fmt.Errorf("runtime timestamp in future")}
 }
 if e:=before.Validate();e!=nil{return out,e}
 out.Before=before
 rank,e:=health.FreshRanking(p,sample,current,now,before.LastSampleUnix,health.DefaultMaxAgeSec,nil)
 if e!=nil{return out,e}
 out.Decisions.Ranking=rank
 paths:=map[string]decision.Path{}
 for _,v:=range rank{paths[v.Name]=v}
 old:=byIP(before.Kernel.Assignments)
 bootstrap:=before.Kernel.Slot==""
 if !bootstrap&&len(old)!=len(current.Inventory.Hosts){return out,fmt.Errorf("inventory membership changed")}
 var hosts []struct{IP,MAC,Base string}
 for _,h:=range current.Inventory.Hosts{hosts=append(hosts,struct{IP,MAC,Base string}{h.IPv4,h.MAC,h.Interface})}
 sort.Slice(hosts,func(i,j int)bool{return hosts[i].IP<hosts[j].IP})
 states:=map[string]decision.AdaptiveState{}
 preferred:=map[string]string{}
 seen:=map[string]bool{}
 verified:=true
 visible:=map[string]bool{}
 if current.NeighborsRead{for _,n:=range current.Neighbors{visible[n.MAC]=true}}
 next:=routing.KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}
 for _,h:=range hosts{
  if seen[h.IP]{return out,fmt.Errorf("duplicate managed IP")};seen[h.IP]=true
  preferred[h.IP]=h.Base
  if before.Preferred!=nil&&before.Preferred[h.IP]!=h.Base{return out,fmt.Errorf("preferred path changed; explicit reconciliation required")}
  var res decision.AdaptiveResult
  if bootstrap{
   res=decision.AdaptiveResult{Destination:h.Base,Verified:paths[h.Base].Health==decision.Up,Reason:"bootstrap_director_base"}
  }else{
   a,ok:=old[h.IP];if !ok||a.MAC!=h.MAC{return out,fmt.Errorf("inventory identity changed")}
   res=decision.EvaluateAdaptive(p,now,a.Destination,h.Base,rank,before.Decisions[h.IP])
   if !visible[h.MAC]{
    st:=before.Decisions[h.IP]
    st.PendingVPN,st.PendingRuns="",0
    st.WANBadVPNRuns,st.WANGoodVPNRuns,st.ReturnStable=0,0,0
    st.DegradeRuns=nil
    res=decision.AdaptiveResult{Destination:a.Destination,Reason:"hold_neighbor_unobserved",State:st}
   }
  }
  states[h.IP]=res.State
  out.Decisions.Devices=append(out.Decisions.Devices,routing.DevicePlan{IP:h.IP,MAC:h.MAC,Base:h.Base,IPv4Target:res.Destination,IPv6Target:res.Destination,Decision:res})
  if bootstrap||res.Destination!=old[h.IP].Destination{verified=verified&&res.Verified}
  if !bootstrap&&res.Destination==old[h.IP].Destination{
   // Preserve exact committed policy even if its current health is unknown.
   // Do not manufacture a verified decision or reproject a stale WAN interface.
   found:=false
   for _,t:=range before.Projection.IPv6Targets{if t.IPv4==h.IP{next.IPv6Targets=append(next.IPv6Targets,t);found=true;break}}
   if !found{return out,fmt.Errorf("missing prior target")}
   next.IPv4ExpectedEgress[h.IP]=before.Projection.IPv4ExpectedEgress[h.IP]
   if v,ok:=before.Projection.IPv4Overrides[h.IP];ok{next.IPv4Overrides[h.IP]=v}
   if res.Destination=="wan"&&(next.IPv4ExpectedEgress[h.IP]!=current.WAN4.Interface||next.IPv6Targets[len(next.IPv6Targets)-1].Egress!=current.WAN6.Interface){return out,fmt.Errorf("unchanged WAN interface drift requires repair")}
  }else if res.Verified{
   one,e:=routing.Project(routing.Plan{Devices:out.Decisions.Devices[len(out.Decisions.Devices)-1:]},current.WAN4.Interface,current.WAN6.Interface);if e!=nil{return out,e}
   next.IPv6Targets=append(next.IPv6Targets,one.IPv6Targets...)
   for k,v:=range one.IPv4ExpectedEgress{next.IPv4ExpectedEgress[k]=v};for k,v:=range one.IPv4Overrides{next.IPv4Overrides[k]=v}
  }
 }
 if !verified{out.Action="hold_unverified";return out,nil}
 var assignments []routing.Assignment
 for _,t:=range next.IPv6Targets{assignments=append(assignments,routing.Assignment{IP:t.IPv4,MAC:t.MAC,Destination:t.Destination})}
 after:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:current.IntentFingerprint,CommittedUnix:now,
  LastSampleUnix:sample.Result.FinishedAt,Profile:p.Name,ProfileFingerprint:fingerprint,Preferred:preferred,LAN:lan,Decisions:states,Projection:next}
 if reflect.DeepEqual(byIP(assignments),old){
  // No firewall calls and no switch timestamp update for a state-only
  // cycle. The future executor must independently verify before saving.
  if len(assignments)>0&&!reflect.DeepEqual(next,before.Projection){return out,fmt.Errorf("same destination but projection drift")}
  after.Kernel=before.Kernel
  after.Projection=before.Projection
  out.Action="state_only"
 }else{
  slot:="A";if before.Kernel.Slot=="A"{slot="B"}
  ledger,e:=kernelrules.Build(next,before.Kernel.Ledger);if e!=nil{return out,e}
  fw,e:=firewall.Build(before.Projection,next,lan,slot);if e!=nil{return out,e}
  after.Kernel=kernelbackend.State{Slot:slot,Ledger:ledger,Assignments:assignments,Chains:fw.Final}
  out.Action="switch"
  if bootstrap{out.Action="bootstrap"}
 }
 if e=after.Validate();e!=nil{return out,e}
 out.After=&after
 return out,nil
}
func (p Prepared) Request()(kernelbackend.Request,error){
 if p.After==nil||(p.Action!="bootstrap"&&p.Action!="switch"){return kernelbackend.Request{},fmt.Errorf("not a routing transaction")}
 return kernelbackend.Request{
  Transition:routing.Transition{IntentFingerprint:p.After.IntentFingerprint,Previous:p.Before.Kernel.Assignments,Desired:p.After.Kernel.Assignments},
  Prior:p.Before.Kernel,OldProjection:p.Before.Projection,NewProjection:p.After.Projection,LAN:p.After.LAN,
 },nil
}
