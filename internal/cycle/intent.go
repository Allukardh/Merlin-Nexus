package cycle

import(
 "fmt"
 "net"
 "net/netip"
 "reflect"
 "sort"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type IntentChange struct{
 IP string `json:"ipv4"`
 MAC string `json:"mac"`
 Kind string `json:"kind"`
 OldBase string `json:"old_base,omitempty"`
 NewBase string `json:"new_base,omitempty"`
 OldDestination string `json:"old_destination,omitempty"`
 NewDestination string `json:"new_destination,omitempty"`
}
type IntentPlan struct{
 Action string `json:"action"`
 Changes []IntentChange `json:"changes,omitempty"`
 ProfileChanged bool `json:"profile_changed"`
 Before runtime.Record `json:"before"`
 After *runtime.Record `json:"after,omitempty"`
 Blockers []string `json:"blockers,omitempty"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func normalizedMAC(raw string)(string,error){
 v,e:=net.ParseMAC(raw);if e!=nil||len(v)!=6{return "",fmt.Errorf("invalid MAC")};return strings.ToUpper(v.String()),nil
}
func freshIntent(s discovery.Snapshot,now int64)bool{return s.ObservationComplete&&s.IntentFingerprint!=""&&s.ObservedAt>0&&s.ObservedAt<=now&&now-s.ObservedAt<=30}
func copyState(s decision.AdaptiveState)decision.AdaptiveState{
 a:=s
 if s.DegradeRuns!=nil{a.DegradeRuns=map[string]int{};for k,v:=range s.DegradeRuns{a.DegradeRuns[k]=v}}
 if s.QuarantineUntil!=nil{a.QuarantineUntil=map[string]int64{};for k,v:=range s.QuarantineUntil{a.QuarantineUntil[k]=v}}
 return a
}
// PrepareIntent is an explicit, pure reconciliation planner. It never
// evaluates adaptive quality or transfers history to a different identity.
// A new base explicitly requests that base; an unchanged base keeps its
// effective destination. A profile change resets threshold-dependent
// counters but retains the actual last-switch timestamp.
func PrepareIntent(p config.AdaptiveProfile,boot string,prior runtime.Record,sample health.Sample,current discovery.Snapshot,lan firewall.LAN,now int64)(IntentPlan,error){
 out:=IntentPlan{Action:"blocked",Before:prior}
 if e:=prior.Validate();e!=nil{return out,e}
 if prior.Idle{return out,fmt.Errorf("idle state requires explicit activation or idle metadata update")}
 if prior.BootID!=boot{return out,runtime.ErrDifferentBoot}
 if prior.CommittedUnix>now||!freshIntent(current,now){return out,fmt.Errorf("stale intent or clock")}
 if prior.ProfileFingerprint==""||len(prior.Preferred)!=len(prior.Kernel.Assignments){return out,fmt.Errorf("original intent metadata unavailable")}
 if !reflect.DeepEqual(prior.LAN,lan){out.Blockers=append(out.Blockers,"connected LAN scope changed; explicit scope migration required");return out,nil}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 out.ProfileChanged=prior.ProfileFingerprint!=fp
 rank,e:=health.FreshRanking(p,sample,current,now,prior.LastSampleUnix,health.DefaultMaxAgeSec,nil);if e!=nil{return out,e}
 healthy:=map[string]bool{};for _,v:=range rank{healthy[v.Name]=v.Health==decision.Up}
 old:=byIP(prior.Kernel.Assignments)
 oldMAC:=map[string]string{}
 for _,a:=range prior.Kernel.Assignments{m,e:=normalizedMAC(a.MAC);if e!=nil{return out,e};if _,ok:=oldMAC[m];ok{return out,fmt.Errorf("duplicate prior MAC")};oldMAC[m]=a.IP}
 visible:=map[string]bool{}
 if current.NeighborsRead{for _,n:=range current.Neighbors{m,e:=normalizedMAC(n.MAC);if e==nil{visible[m]=true}}}
 seenIP,seenMAC:=map[string]bool{},map[string]bool{}
 states:=map[string]decision.AdaptiveState{}
 preferred:=map[string]string{}
 next:=routing.KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}
 var hosts []struct{IP,MAC,Base string}
 for _,h:=range current.Inventory.Hosts{hosts=append(hosts,struct{IP,MAC,Base string}{h.IPv4,h.MAC,h.Interface})}
 sort.Slice(hosts,func(i,j int)bool{return hosts[i].IP<hosts[j].IP})
 for _,h:=range hosts{
  m,e:=normalizedMAC(h.MAC);if e!=nil{return out,e}
  ip,e:=netip.ParseAddr(h.IP);if e!=nil||!ip.Is4()||ip.String()!=h.IP||seenIP[h.IP]||seenMAC[m]||len(h.Base)!=4||!strings.HasPrefix(h.Base,"wgc")||h.Base[3]<'1'||h.Base[3]>'5'{return out,fmt.Errorf("invalid or duplicate current host")}
  seenIP[h.IP],seenMAC[m]=true,true
  preferred[h.IP]=h.Base
  before,exists:=old[h.IP]
  if exists{oldm,_:=normalizedMAC(before.MAC);if oldm!=m{out.Blockers=append(out.Blockers,"IP reassigned to different MAC: "+h.IP);continue}}
  if oldip,ok:=oldMAC[m];ok&&oldip!=h.IP{out.Blockers=append(out.Blockers,"MAC changed reserved IP: "+m);continue}
  kind,dest:="added",h.Base
  var st decision.AdaptiveState
  if exists{
   kind="retained";dest=before.Destination;st=copyState(prior.Decisions[h.IP])
   if prior.Preferred[h.IP]!=h.Base{kind="preference_changed";dest=h.Base}
   if out.ProfileChanged||kind=="preference_changed"{
    last:=st.LastSwitchUnix
    st=decision.AdaptiveState{};st.LastSwitchUnix=last
   }
  }
  if kind!="retained"{
   if !healthy[dest]||!visible[m]{out.Blockers=append(out.Blockers,"new destination or device not verified: "+h.IP)}
   if exists&&dest!=before.Destination{st.LastSwitchUnix=now}
   out.Changes=append(out.Changes,IntentChange{IP:h.IP,MAC:h.MAC,Kind:kind,OldBase:prior.Preferred[h.IP],NewBase:h.Base,OldDestination:before.Destination,NewDestination:dest})
  }
  states[h.IP]=st
  if kind=="retained"{
   if dest=="wan"&&!p.Policy.WANFallbackEnabled{out.Blockers=append(out.Blockers,"new profile disallows established WAN: "+h.IP)}
   found:=false
   for _,t:=range prior.Projection.IPv6Targets{if t.IPv4==h.IP{next.IPv6Targets=append(next.IPv6Targets,t);found=true
    if dest=="wan"&&(t.Egress!=current.WAN6.Interface||prior.Projection.IPv4ExpectedEgress[h.IP]!=current.WAN4.Interface){out.Blockers=append(out.Blockers,"WAN interface changed: "+h.IP)}
    break}}
   if !found{return out,fmt.Errorf("prior projection missing")}
   next.IPv4ExpectedEgress[h.IP]=prior.Projection.IPv4ExpectedEgress[h.IP]
   if v,ok:=prior.Projection.IPv4Overrides[h.IP];ok{next.IPv4Overrides[h.IP]=v}
  }else{
   one,e:=routing.Project(routing.Plan{Devices:[]routing.DevicePlan{{IP:h.IP,MAC:h.MAC,Base:h.Base,IPv4Target:dest,IPv6Target:dest,Decision:decision.AdaptiveResult{Destination:dest,Verified:true}}}},current.WAN4.Interface,current.WAN6.Interface)
   if e!=nil{return out,e}
   next.IPv6Targets=append(next.IPv6Targets,one.IPv6Targets...)
   for k,v:=range one.IPv4ExpectedEgress{next.IPv4ExpectedEgress[k]=v};for k,v:=range one.IPv4Overrides{next.IPv4Overrides[k]=v}
  }
 }
 for _,a:=range prior.Kernel.Assignments{if !seenIP[a.IP]{out.Changes=append(out.Changes,IntentChange{IP:a.IP,MAC:a.MAC,Kind:"removed_to_native",OldBase:prior.Preferred[a.IP],OldDestination:a.Destination})}}
 if len(out.Blockers)!=0{return out,nil}
 after:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:current.IntentFingerprint,CommittedUnix:now,LastSampleUnix:sample.Result.FinishedAt,Profile:p.Name,ProfileFingerprint:fp,Preferred:preferred,LAN:lan,Projection:next,Decisions:states}
 var assignments []routing.Assignment
 for _,t:=range next.IPv6Targets{assignments=append(assignments,routing.Assignment{IP:t.IPv4,MAC:t.MAC,Destination:t.Destination})}
 if reflect.DeepEqual(byIP(assignments),old)&&reflect.DeepEqual(next,prior.Projection){
  after.Kernel=prior.Kernel;after.Projection=prior.Projection;out.Action="metadata_only"
 }else{
  slot:="A";if prior.Kernel.Slot=="A"{slot="B"}
  ledger,e:=kernelrules.Build(next,prior.Kernel.Ledger);if e!=nil{return out,e}
  fw,e:=firewall.Build(prior.Projection,next,lan,slot);if e!=nil{return out,e}
  after.Kernel=kernelbackend.State{Slot:slot,Ledger:ledger,Assignments:assignments,Chains:fw.Final}
  out.Action="reconcile_policy"
 }
 if e=after.Validate();e!=nil{return out,e}
 out.After=&after
 return out,nil
}
