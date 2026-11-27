package cycle

import (
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type RetirementMode = control.RetirementMode
const (
 RetirementRestorable = control.RetirementRestorable
 RetirementForwardOnly = control.RetirementForwardOnly
)

type RetirementHost struct {
 Assignment routing.Assignment `json:"assignment"`
 OwnedIPv4Overlay bool `json:"owned_ipv4_overlay"`
}

type RetirementScope struct {
 Mode RetirementMode `json:"mode"`
 Hosts []RetirementHost `json:"hosts"`
}

// ClassifyRetirementPrior derives candidate mode from canonical committed
// evidence, not from the current native route or a caller-provided label.
// Even all-overlay candidates still require live prior route verification.
func ClassifyRetirementPrior(prior runtime.Record)(RetirementScope,error){
 var out RetirementScope
 if e:=prior.Validate();e!=nil{return out,e}
 if prior.Idle||prior.Kernel.Slot==""||len(prior.Kernel.Assignments)==0||prior.ProfileFingerprint==""||len(prior.Preferred)!=len(prior.Kernel.Assignments){return out,fmt.Errorf("established active policy required")}
 owned:=map[string]string{}
 for _,r:=range prior.Kernel.Ledger.IPv4{owned[r.Source]=r.Table}
 seen:=map[string]bool{}
 var hosts []RetirementHost
 mode:=RetirementRestorable
 for _,a:=range prior.Kernel.Assignments{
  m,e:=normalizedMAC(a.MAC);if e!=nil||seen[m]{return out,fmt.Errorf("invalid or duplicate prior MAC")}
  seen[m]=true
  table,has:=owned[a.IP]
  projected,overlay:=prior.Projection.IPv4Overrides[a.IP]
  if has!=overlay||has&&(table!=projected||!priorOverlay(a.Destination,table)){return out,fmt.Errorf("inconsistent owned overlay for %s",a.IP)}
  if !has{mode=RetirementForwardOnly}
  a.MAC=m
  hosts=append(hosts,RetirementHost{Assignment:a,OwnedIPv4Overlay:has})
 }
 sort.Slice(hosts,func(i,j int)bool{return hosts[i].Assignment.IP<hosts[j].Assignment.IP})
 return RetirementScope{Mode:mode,Hosts:hosts},nil
}

// ExpandedIdleRelease is a read-only proposal. It is deliberately not
// accepted by the current single-overlay executor or lifecycle dispatcher.
type ExpandedIdleRelease struct {
 IdleReleasePlan
 Scope RetirementScope `json:"scope"`
}

// PrepareExpandedIdleRelease validates all former hosts as one scope. No
// route simulations or live chain reads happen here: a later typed gate
// must independently prove those, absence of pending work, and prior state.
func PrepareExpandedIdleRelease(p config.AdaptiveProfile,boot string,prior runtime.Record,current discovery.Snapshot,lan firewall.LAN,now int64)(ExpandedIdleRelease,error){
 var out ExpandedIdleRelease
 scope,e:=ClassifyRetirementPrior(prior);if e!=nil{return out,e}
 if prior.BootID!=boot{return out,runtime.ErrDifferentBoot}
 if prior.CommittedUnix>now||!freshIntent(current,now)||!reflect.DeepEqual(prior.LAN,lan){return out,fmt.Errorf("retirement scope, clock or LAN not verified")}
 if current.Inventory.IntentStatus!=inventory.IntentZero||len(current.Inventory.VPNRules)==0||len(current.Inventory.Hosts)!=0||current.IntentFingerprint==prior.IntentFingerprint{return out,fmt.Errorf("explicit changed zero selection required")}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if prior.ProfileFingerprint!=fp||prior.Profile!=p.Name{return out,fmt.Errorf("profile changed")}
 if !current.WAN4.ReadOK||!current.WAN4.Coverage||current.WAN4.Interface==""||!current.WAN6.ReadOK||!current.WAN6.Coverage||current.WAN6.Interface==""{return out,fmt.Errorf("native main coverage unavailable")}
 if lan.Interface!="br0"{return out,fmt.Errorf("unsupported native LAN interface")}
 local4,e:=preflight.ConnectedPrefixes(current.WAN4.Raw,lan.Interface,true);if e!=nil{return out,e}
 local6,e:=preflight.ConnectedPrefixes(current.WAN6.Raw,lan.Interface,false);if e!=nil{return out,e}
 if len(local4)==0||len(local6)==0||!reflect.DeepEqual(local4,lan.Local4)||!reflect.DeepEqual(local6,lan.Local6){return out,fmt.Errorf("observed connected LAN differs from committed scope")}
 if e=prior.Kernel.Ledger.Verify(current.Rules4,current.Rules6);e!=nil{return out,e}
 for _,h:=range scope.Hosts{
  if e=nativeReturnIdentity(current,h.Assignment);e!=nil{return out,fmt.Errorf("retirement host %s: %w",h.Assignment.IP,e)}
  if e=nativeReturnScope(current,h.Assignment,lan);e!=nil{return out,fmt.Errorf("retirement host %s: %w",h.Assignment.IP,e)}
 }
 plan,e:=firewall.Build(prior.Projection,routing.KernelProjection{},lan,prior.Kernel.Slot);if e!=nil{return out,e}
 if len(plan.AffectedMACs)!=len(scope.Hosts)||len(plan.Temporary)!=2{return out,fmt.Errorf("incomplete retirement protection scope")}
 next:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:current.IntentFingerprint,CommittedUnix:now,Profile:p.Name,ProfileFingerprint:fp,LAN:lan,Idle:true}
 if e=next.Validate();e!=nil{return out,e}
 return ExpandedIdleRelease{IdleReleasePlan:IdleReleasePlan{Before:prior,After:next,Temporary:plan.Temporary,AffectedMACs:plan.AffectedMACs},Scope:scope},nil
}
