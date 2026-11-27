package cycle

import(
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type PartialRemovalScope struct{
 Mode RetirementMode `json:"mode"`
 Removed []RetirementHost `json:"removed"`
 Retained []RetirementHost `json:"retained"`
}
type PartialRemovalPlan struct{
 Before runtime.Record `json:"before"`
 After runtime.Record `json:"after"`
 Scope PartialRemovalScope `json:"scope"`
 Firewall firewall.Plan `json:"firewall"`
 Delete kernelrules.Ledger `json:"delete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// partialRemovalPair rebuilds the exact desired record from the retained
// IP set. No ranking, new destination, history reset or sample timestamp.
// A removal is rollback-capable only if every removed host had an
// independently owned IPv4 overlay. Retained native bases remain required.
func partialRemovalPair(a runtime.Record,keep map[string]bool,intent string,now int64)(PartialRemovalPlan,error){
 var out PartialRemovalPlan
 all,e:=ClassifyRetirementPrior(a);if e!=nil{return out,e}
 if len(keep)==0||len(keep)>=len(all.Hosts)||intent==a.IntentFingerprint||now<a.CommittedUnix{return out,fmt.Errorf("strict nonempty retained subset required")}
 b:=runtime.Record{Schema:runtime.Schema,BootID:a.BootID,IntentFingerprint:intent,CommittedUnix:now,LastSampleUnix:a.LastSampleUnix,Profile:a.Profile,ProfileFingerprint:a.ProfileFingerprint,LAN:a.LAN,Preferred:map[string]string{},Decisions:map[string]decision.AdaptiveState{},Projection:routing.KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}}
 b.LAN.Local4=append([]string(nil),a.LAN.Local4...);b.LAN.Local6=append([]string(nil),a.LAN.Local6...)
 scope:=PartialRemovalScope{Mode:RetirementRestorable}
 for _,h:=range all.Hosts{
  ip:=h.Assignment.IP
  if !keep[ip]{scope.Removed=append(scope.Removed,h);if !h.OwnedIPv4Overlay{scope.Mode=RetirementForwardOnly};continue}
  scope.Retained=append(scope.Retained,h)
  b.Preferred[ip]=a.Preferred[ip];b.Decisions[ip]=copyState(a.Decisions[ip])
  b.Projection.IPv4ExpectedEgress[ip]=a.Projection.IPv4ExpectedEgress[ip]
  if v,ok:=a.Projection.IPv4Overrides[ip];ok{b.Projection.IPv4Overrides[ip]=v}
 }
 if len(scope.Retained)!=len(keep){return out,fmt.Errorf("unknown retained identity")}
 // Preserve assignment/target ordering and exact MAC spelling of the
 // canonical prior. Scope ordering is independent and deterministic.
 var assignments []routing.Assignment
 for _,v:=range a.Kernel.Assignments{if keep[v.IP]{assignments=append(assignments,v)}}
 for _,v:=range a.Projection.IPv6Targets{if keep[v.IPv4]{b.Projection.IPv6Targets=append(b.Projection.IPv6Targets,v)}}
 slot:="A";if a.Kernel.Slot=="A"{slot="B"}
 ledger,e:=kernelrules.Build(b.Projection,a.Kernel.Ledger);if e!=nil{return out,e}
 fw,e:=firewall.Build(a.Projection,b.Projection,b.LAN,slot);if e!=nil{return out,e}
 var macs []string
 for _,h:=range scope.Removed{macs=append(macs,h.Assignment.MAC)};sort.Strings(macs)
 if !reflect.DeepEqual(fw.AffectedMACs,macs)||len(fw.Temporary)!=2{return out,fmt.Errorf("partial removal guard scope mismatch")}
 b.Kernel=kernelbackend.State{Slot:slot,Ledger:ledger,Assignments:assignments,Chains:fw.Final}
 if e=b.Validate();e!=nil{return out,e}
 diff:=func(old,next []kernelrules.Rule)([]kernelrules.Rule,error){
  known:=map[kernelrules.Rule]bool{};for _,v:=range old{known[v]=true}
  retained:=map[kernelrules.Rule]bool{};for _,v:=range next{if !known[v]{return nil,fmt.Errorf("partial removal cannot add or replace rules")};retained[v]=true}
  var del []kernelrules.Rule;for _,v:=range old{if !retained[v]{del=append(del,v)}}
  return del,nil
 }
 var del kernelrules.Ledger
 del.IPv4,e=diff(a.Kernel.Ledger.IPv4,b.Kernel.Ledger.IPv4);if e!=nil{return out,e}
 del.IPv6,e=diff(a.Kernel.Ledger.IPv6,b.Kernel.Ledger.IPv6);if e!=nil{return out,e}
 return PartialRemovalPlan{Before:a,After:b,Scope:scope,Firewall:fw,Delete:del},nil
}

// partialRemovalNativeScope is reusable at exact before/after and later
// guarded intermediate ledger boundaries. Native selector grammar stays
// narrow and every retained and removed identity must remain observable.
func partialRemovalNativeScope(q PartialRemovalPlan,s discovery.Snapshot,now int64,ledger kernelrules.Ledger)error{
 a,b:=q.Before,q.After
 if now<b.CommittedUnix||!freshIntent(s,now)||s.IntentFingerprint!=b.IntentFingerprint||s.Inventory.IntentStatus!=inventory.IntentSelected||len(s.Inventory.VPNRules)==0||len(s.Inventory.Hosts)!=len(q.Scope.Retained){return fmt.Errorf("partial removal intent or clock changed")}
 if !s.WAN4.ReadOK||!s.WAN4.Coverage||s.WAN4.Interface==""||!s.WAN6.ReadOK||!s.WAN6.Coverage||s.WAN6.Interface==""||a.LAN.Interface!="br0"{return fmt.Errorf("partial removal main coverage or LAN unavailable")}
 v4,e:=preflight.ConnectedPrefixes(s.WAN4.Raw,a.LAN.Interface,true);if e!=nil{return e}
 v6,e:=preflight.ConnectedPrefixes(s.WAN6.Raw,a.LAN.Interface,false);if e!=nil{return e}
 if len(v4)==0||len(v6)==0||!reflect.DeepEqual(v4,a.LAN.Local4)||!reflect.DeepEqual(v6,a.LAN.Local6){return fmt.Errorf("partial removal connected LAN changed")}
 if e=ledger.Verify(s.Rules4,s.Rules6);e!=nil{return e}
 // Rebuild selected hosts from raw parsed Director evidence, rather than
 // trusting a caller-supplied selection projection in isolation.
 hosts,e:=inventory.BuildHosts(s.Inventory.VPNRules,s.Inventory.Reservations);if e!=nil{return e}
 if !reflect.DeepEqual(hosts,s.Inventory.Hosts){return fmt.Errorf("selected inventory projection mismatch")}
 old:=byIP(a.Kernel.Assignments);seen:=map[string]bool{}
 for _,h:=range s.Inventory.Hosts{
  v,ok:=old[h.IPv4];m,e:=normalizedMAC(h.MAC);if e!=nil||!ok||seen[h.IPv4]||m!=v.MAC||b.Preferred[h.IPv4]!=h.Interface{return fmt.Errorf("retained identity or preference changed")}
  seen[h.IPv4]=true
  if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return e}
  count:=0
  for _,r:=range s.Inventory.Reservations{z,e:=normalizedMAC(r.MAC);if e!=nil{return e};if r.IPv4==v.IP||z==m{if r.IPv4!=v.IP||z!=m{return fmt.Errorf("retained reservation rebound")};count++}}
  if count!=1||!s.NeighborsRead{return fmt.Errorf("retained reservation or neighbors unavailable")}
  found:=false;for _,n:=range s.Neighbors{z,e:=normalizedMAC(n.MAC);if e!=nil{return e};if z==m{found=true}}
  if !found{return fmt.Errorf("retained neighbor missing")}
  if e=nativeReturnScope(s,v,a.LAN);e!=nil{return e}
  if v.Destination=="wan"{
   if b.Projection.IPv4ExpectedEgress[v.IP]!=s.WAN4.Interface{return fmt.Errorf("retained WAN IPv4 changed")}
   for _,t:=range b.Projection.IPv6Targets{if t.IPv4==v.IP&&t.Egress!=s.WAN6.Interface{return fmt.Errorf("retained WAN IPv6 changed")}}
  }
 }
 for _,h:=range q.Scope.Removed{
  if e=nativeReturnIdentity(s,h.Assignment);e!=nil{return e}
  if e=nativeReturnScope(s,h.Assignment,a.LAN);e!=nil{return e}
 }
 return nil
}

// PreparePartialRemoval is pure. Only removals, never additions, base
// changes, profile migration, full retirement or identity migration.
func PreparePartialRemoval(p config.AdaptiveProfile,boot string,a runtime.Record,s discovery.Snapshot,lan firewall.LAN,now int64)(PartialRemovalPlan,error){
 var out PartialRemovalPlan
 if a.BootID!=boot{return out,runtime.ErrDifferentBoot}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if fp!=a.ProfileFingerprint||p.Name!=a.Profile||!reflect.DeepEqual(lan,a.LAN){return out,fmt.Errorf("partial removal profile or LAN changed")}
 keep:=map[string]bool{}
 for _,h:=range s.Inventory.Hosts{if keep[h.IPv4]{return out,fmt.Errorf("duplicate retained host")};keep[h.IPv4]=true}
 q,e:=partialRemovalPair(a,keep,s.IntentFingerprint,now);if e!=nil{return out,e}
 if e=partialRemovalNativeScope(q,s,now,a.Kernel.Ledger);e!=nil{return out,e}
 return q,nil
}
