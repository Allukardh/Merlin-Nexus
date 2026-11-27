package cycle

import(
 "context"
 "fmt"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Derive canonical counterfactual prior overlays from a real two-host
// bootstrap fixture. Only the local record and snapshot copies change;
// this pure planning test never installs a counterfactual policy.
func expandedRetirementFixture(t *testing.T,overlays int,shared bool)(recoveryFixture,config.AdaptiveProfile,runtime.Record,discovery.Snapshot){
 t.Helper()
 ctx:=context.Background();f,files,g,p:=cleanBootstrapFixture(t)
 if shared{files.raw=firstHost+"<1>Other>192.0.2.11>>WGC1";f.k.nativeBase["192.0.2.11"]="wgc1"}
 sample:=intentSample(t,f,p,1000)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 v,e:=g.Bootstrap(ctx,f.ctl,p,sample,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)}
 a:=*st
 a.Projection.IPv4Overrides=map[string]string{}
 for i,h:=range a.Kernel.Assignments{
  if i>=overlays{continue}
  base:="wgc1";if h.Destination==base{base="wgc2"}
  a.Preferred[h.IP]=base
  a.Projection.IPv4Overrides[h.IP]=h.Destination
 }
 a.Kernel.Ledger,e=kernelrules.Build(a.Projection,a.Kernel.Ledger);if e!=nil{t.Fatal(e)}
 fw,e:=firewall.Build(a.Projection,a.Projection,a.LAN,a.Kernel.Slot);if e!=nil{t.Fatal(e)}
 a.Kernel.Chains=fw.Final
 if e=a.Validate();e!=nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.11")
 f.k.now=1600;s:=discovery.Read(ctx,f.k,files,1600)
 for _,r:=range a.Kernel.Ledger.IPv4{s.Rules4+=fmt.Sprintf("\n%d: from %s lookup %s",r.Priority,r.Source,r.Table)}
 if e=a.Kernel.Ledger.Verify(s.Rules4,s.Rules6);e!=nil{t.Fatal(e)}
 return f,p,a,s
}

func TestExpandedRetirementCanonicalCandidates(t *testing.T){
 for _,shared:=range []bool{false,true}{
  for _,overlays:=range []int{0,1,2}{
   t.Run(fmt.Sprintf("shared=%v/overlays=%d",shared,overlays),func(t *testing.T){
    f,p,a,s:=expandedRetirementFixture(t,overlays,shared)
    n:=f.k.writes;before,e:=f.store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
    q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1600)
    mode:=RetirementForwardOnly;if overlays==2{mode=RetirementRestorable}
    if e!=nil||q.Scope.Mode!=mode||q.ApplyEnabled||!q.After.Idle||len(q.Scope.Hosts)!=2||len(q.AffectedMACs)!=2||len(q.Temporary)!=2{t.Fatal(q,e)}
    for i,h:=range q.Scope.Hosts{if h.OwnedIPv4Overlay!=(i<overlays){t.Fatal("wrong overlay evidence",h)}}
    if len(q.After.Kernel.Ledger.IPv4)+len(q.After.Kernel.Ledger.IPv6)+len(q.After.Kernel.Chains)!=0{t.Fatal("idle policy not empty")}
    want6:=2;if shared{want6=1}
    if len(q.Before.Kernel.Ledger.IPv6)!=want6{t.Fatal("shared destination not deduplicated")}
    if !reflect.DeepEqual(q.AffectedMACs,[]string{"02:00:00:00:00:10","02:00:00:00:00:11"}){t.Fatal(q.AffectedMACs)}
    if f.k.writes!=n{t.Fatal("planning wrote kernel")}
    if after,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(before,after){t.Fatal("planning changed record",e)}
    if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("planning wrote journal",e)}
   })
  }
 }
}

func TestExpandedSingleNativeAndOverlay(t *testing.T){
 ctx:=context.Background()
 f,files,_,p:=intentExecutionFixture(t)
 a,e:=f.store.Load(integrationBoot);if e!=nil||a==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300
 s:=discovery.Read(ctx,f.k,files,1300)
 q,e:=PrepareExpandedIdleRelease(p,integrationBoot,*a,s,a.LAN,1300)
 if e!=nil||q.Scope.Mode!=RetirementForwardOnly||len(q.Scope.Hosts)!=1{t.Fatal(q,e)}
 if _,e=PrepareIdleRelease(p,integrationBoot,*a,s,a.LAN,1300);e==nil{t.Fatal("old planner expanded")}
 f,_,_,p,prior:=retireFixture(t)
 s=discovery.Read(ctx,f.k,f.gate.Files,1600)
 old,e:=PrepareIdleRelease(p,integrationBoot,prior,s,prior.LAN,1600);if e!=nil{t.Fatal(e)}
 q,e=PrepareExpandedIdleRelease(p,integrationBoot,prior,s,prior.LAN,1600)
 if e!=nil||q.Scope.Mode!=RetirementRestorable||!reflect.DeepEqual(q.IdleReleasePlan,old){t.Fatal(q,e)}
}

func TestExpandedRetirementRefusals(t *testing.T){
 f,p,a,s:=expandedRetirementFixture(t,1,true)
 n:=f.k.writes
 refuse:=func(label string,prior runtime.Record,cur discovery.Snapshot){
  t.Helper()
  q,e:=PrepareExpandedIdleRelease(p,integrationBoot,prior,cur,prior.LAN,1600)
  if e==nil||q.ApplyEnabled||len(q.Scope.Hosts)!=0||f.k.writes!=n{t.Fatalf("%s accepted: %+v %v",label,q,e)}
 }
 bad:=s;bad.Inventory.IntentStatus=inventory.IntentEmptyUnconfirmed;refuse("unconfirmed empty",a,bad)
 bad=s;bad.Inventory.VPNRules=nil;refuse("raw empty",a,bad)
 bad=s;bad.Inventory.IntentStatus=inventory.IntentSelected;refuse("partial selection",a,bad)
 bad=s;bad.Neighbors=bad.Neighbors[:1];refuse("offline second host",a,bad)
 bad=s;bad.NeighborsRead=false;refuse("neighbor read failed",a,bad)
 bad=s;bad.Inventory.Reservations=nil;refuse("missing reservation",a,bad)
 bad=s;bad.Rules4+="\n11211: from 192.0.2.11 lookup wgc1";refuse("native rule claims second host",a,bad)
 bad=s;bad.Rules6="0: from all lookup local\n32766: from all lookup main";refuse("missing shared IPv6 rule",a,bad)
 bad=s;bad.WAN6.Coverage=false;refuse("main coverage absent",a,bad)
 bad=s;bad.ObservedAt=1500;refuse("stale observation",a,bad)
 bad=s;bad.WAN6.Raw="default dev ppp0\n2001:db8:1::/64 dev br0 proto kernel";refuse("changed observed LAN prefix",a,bad)
 bad=s;bad.Inventory.Reservations=append([]inventory.Reservation(nil),s.Inventory.Reservations...)
 for i,r:=range bad.Inventory.Reservations{if r.IPv4=="192.0.2.11"{bad.Inventory.Reservations[i].MAC="02:00:00:00:00:99"}}
 refuse("rebound second identity",a,bad)
 bad=s;bad.Inventory.VPNRules=append([]inventory.VPNRule(nil),s.Inventory.VPNRules...)
 bad.Inventory.VPNRules=append(bad.Inventory.VPNRules,inventory.VPNRule{Enabled:true,LocalIPv4:"192.0.2.11",Interface:"wan"})
 refuse("enabled native policy claims second host",a,bad)
 invalid:=a;invalid.Projection.IPv4Overrides=map[string]string{"192.0.2.10":"main"};refuse("inconsistent overlay",invalid,s)
 // A native rule unrelated to all former managed hosts remains untouched.
 ok:=s;ok.Rules4+="\n11212: from 192.0.2.99 lookup wgc2"
 if _,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,ok,a.LAN,1600);e!=nil{t.Fatal("unrelated native policy rejected",e)}
}

func TestExpandedRetirementRealMixedPriorRemainsAdvisory(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 s:=discovery.Read(ctx,f.k,files,1900)
 n:=f.k.writes
 q,e:=PrepareExpandedIdleRelease(p,integrationBoot,prior,s,prior.LAN,1900)
 if e!=nil||q.Scope.Mode!=RetirementForwardOnly||len(q.Scope.Hosts)!=2||!q.Scope.Hosts[0].OwnedIPv4Overlay||q.Scope.Hosts[1].OwnedIPv4Overlay||len(q.Before.Kernel.Ledger.IPv6)!=1{t.Fatal(q,e)}
 // The existing execution path is deliberately still single-overlay.
 if v:=ClassifyLifecycle(p,integrationBoot,&prior,nil,s,drift.Report{Classification:"intact"},prior.LAN,1900);v.Action!="plan_expanded_retirement"||v.NeedsSample||v.ApplyEnabled{t.Fatal(v)}
 if _,e=g.Retire(ctx,f.ctl,p,false);e==nil||f.k.writes!=n{t.Fatal("old executor expanded",e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("advisory work wrote journal",e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal("state changed",e)}
}
