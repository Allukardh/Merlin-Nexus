package cycle

import(
 "context"
 "fmt"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Three-host counterfactual prior from a real bootstrap: host 10 is
// retained, 11/12 removed. No synthetic policy is installed in the kernel.
func partialPlanningFixture(t *testing.T,retained,one,two,baseOne,baseTwo string)(recoveryFixture,config.AdaptiveProfile,runtime.Record,discovery.Snapshot){
 t.Helper()
 ctx:=context.Background()
 f,files,g,p:=cleanBootstrapFixture(t)
 s:=intentSample(t,f,p,1000)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
 saved,e:=f.store.Load(integrationBoot);if e!=nil||saved==nil{t.Fatal(e)}
 a:=*saved
 ds:=[]routing.DevicePlan{}
 for j,d:=range []struct{base,dest string}{{"wgc1",retained},{baseOne,one},{baseTwo,two}}{
  ip:=fmt.Sprintf("192.0.2.%d",10+j);mac:=fmt.Sprintf("02:00:00:00:00:%02d",10+j)
  ds=append(ds,routing.DevicePlan{IP:ip,MAC:mac,Base:d.base,IPv4Target:d.dest,IPv6Target:d.dest,Decision:decision.AdaptiveResult{Destination:d.dest,Verified:true}})
 }
 a.Projection,e=routing.Project(routing.Plan{Devices:ds},"ppp0","ppp0");if e!=nil{t.Fatal(e)}
 a.Preferred=map[string]string{};a.Decisions=map[string]decision.AdaptiveState{};a.Kernel.Assignments=nil
 for _,v:=range ds{
  a.Preferred[v.IP]=v.Base
  st:=decision.AdaptiveState{};st.LastSwitchUnix=900;st.DegradeRuns=map[string]int{"wgc1":2};a.Decisions[v.IP]=st
  a.Kernel.Assignments=append(a.Kernel.Assignments,routing.Assignment{IP:v.IP,MAC:v.MAC,Destination:v.IPv4Target})
 }
 a.Kernel.Ledger,e=kernelrules.Build(a.Projection,a.Kernel.Ledger);if e!=nil{t.Fatal(e)}
 fw,e:=firewall.Build(a.Projection,a.Projection,a.LAN,a.Kernel.Slot);if e!=nil{t.Fatal(e)};a.Kernel.Chains=fw.Final
 if e=a.Validate();e!=nil{t.Fatal(e)}
 files.raw=firstHost+"<0>Other>192.0.2.11>>WGC2<0>Third>192.0.2.12>>WGC3"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1600
 cur:=discovery.Read(ctx,f.k,files,1600)
 cur.Inventory.Reservations=append(cur.Inventory.Reservations,inventory.Reservation{IPv4:"192.0.2.12",MAC:"02:00:00:00:00:12"})
 cur.Neighbors=append(cur.Neighbors,routeverify.Neighbor{Address:"2001:db8::12",MAC:"02:00:00:00:00:12",State:"STALE"})
 raw4:=[]string{};for _,v:=range strings.Split(cur.Rules4,"\n"){if !strings.HasPrefix(v,"9"){raw4=append(raw4,v)}}
 cur.Rules4=strings.Join(raw4,"\n")
 for _,v:=range a.Kernel.Ledger.IPv4{cur.Rules4+=fmt.Sprintf("\n%d: from %s lookup %s",v.Priority,v.Source,v.Table)}
 cur.Rules6="0: from all lookup local\n32766: from all lookup main"
 for _,v:=range a.Kernel.Ledger.IPv6{cur.Rules6+=fmt.Sprintf("\n%d: from all fwmark 0x%x/0xf0000 lookup %s",v.Priority,v.Mark,v.Table)}
 return f,p,a,cur
}

func TestPartialRemovalPlanningMatrix(t *testing.T){
 for _,tc:=range []struct{retained,one,two,baseOne,baseTwo string;mode RetirementMode;del4,del6 int}{
  {"wgc1","wgc1","wgc1","wgc1","wgc1",RetirementForwardOnly,0,0},
  {"wgc1","wgc2","wgc3","wgc2","wgc3",RetirementForwardOnly,0,2},
  {"wgc1","wgc1","wgc3","wgc2","wgc3",RetirementForwardOnly,1,1},
  {"wgc1","wgc2","wgc2","wgc1","wgc3",RetirementRestorable,2,1},
  {"wgc1","wgc1","wgc1","wgc2","wgc3",RetirementRestorable,2,0},
  {"wgc2","wgc2","wgc3","wgc1","wgc3",RetirementForwardOnly,1,1},
  {"wan","wan","wgc3","wgc2","wgc3",RetirementForwardOnly,1,1},
  {"wgc1","wan","wan","wgc2","wgc3",RetirementRestorable,2,1},
 }{
  t.Run(fmt.Sprintf("%v",tc),func(t *testing.T){
   f,p,a,s:=partialPlanningFixture(t,tc.retained,tc.one,tc.two,tc.baseOne,tc.baseTwo)
   n:=f.k.writes;old,e:=f.store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
   q,e:=PreparePartialRemoval(p,integrationBoot,a,s,a.LAN,1600)
   if e!=nil||q.ApplyEnabled||q.After.Idle||q.Scope.Mode!=tc.mode||len(q.Scope.Removed)!=2||len(q.Scope.Retained)!=1||len(q.Delete.IPv4)!=tc.del4||len(q.Delete.IPv6)!=tc.del6{t.Fatal(q,e)}
   if !reflect.DeepEqual(q.Firewall.AffectedMACs,[]string{"02:00:00:00:00:11","02:00:00:00:00:12"})||len(q.Firewall.Final)!=3||len(q.Firewall.Temporary)!=2||q.After.Kernel.Slot==a.Kernel.Slot{t.Fatal(q.Firewall)}
   ip:="192.0.2.10"
   if q.After.LastSampleUnix!=a.LastSampleUnix||!reflect.DeepEqual(q.After.Decisions[ip],a.Decisions[ip])||q.After.Kernel.Assignments[0]!=a.Kernel.Assignments[0]||q.After.Preferred[ip]!=a.Preferred[ip]||!reflect.DeepEqual(q.After.Projection.IPv6Targets,a.Projection.IPv6Targets[:1])||len(q.After.Kernel.Ledger.IPv6)!=1{t.Fatal("retained policy changed")}
   if len(q.After.Kernel.Ledger.IPv4)!=len(a.Kernel.Ledger.IPv4)-tc.del4{t.Fatal("retained overlay changed")}
   q.After.Decisions[ip].DegradeRuns["wgc1"]=99
   if a.Decisions[ip].DegradeRuns["wgc1"]!=2{t.Fatal("retained history aliased")}
   if f.k.writes!=n{t.Fatal("pure planner wrote kernel")}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,old){t.Fatal(st,e)}
   if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
  })
 }
}

func TestPartialRemovalRefusesUnverifiedScope(t *testing.T){
 _,p,a,s:=partialPlanningFixture(t,"wgc1","wgc1","wgc3","wgc2","wgc3")
 refuse:=func(label string,cur discovery.Snapshot){t.Helper();q,e:=PreparePartialRemoval(p,integrationBoot,a,cur,a.LAN,1600);if e==nil||q.ApplyEnabled||len(q.Scope.Removed)!=0{t.Fatal(label,q,e)}}
 bad:=s;bad.Inventory.IntentStatus=inventory.IntentZero;refuse("zero",bad)
 bad=s;bad.IntentFingerprint=a.IntentFingerprint;refuse("same intent",bad)
 bad=s;bad.Inventory.VPNRules=nil;refuse("raw empty",bad)
 bad=s;bad.Inventory.Hosts=nil;refuse("full removal",bad)
 bad=s;bad.Inventory.Hosts=append([]inventory.Host(nil),s.Inventory.Hosts...);bad.Inventory.Hosts[0].Interface="wgc2";refuse("base changed",bad)
 bad=s;bad.Inventory.Hosts=append([]inventory.Host(nil),s.Inventory.Hosts...);bad.Inventory.Hosts[0].MAC="02:00:00:00:00:99";refuse("rebound",bad)
 bad=s;bad.Neighbors=bad.Neighbors[:2];refuse("missing removed neighbor",bad)
 bad=s;bad.Neighbors=bad.Neighbors[1:];refuse("missing retained neighbor",bad)
 bad=s;bad.Rules4+="\n11212: from 192.0.2.12 lookup wgc3";refuse("stale removed native base",bad)
 bad=s;bad.Rules4=strings.Replace(bad.Rules4,"from 192.0.2.10 lookup wgc1","from 192.0.2.10 lookup wgc2",1);refuse("wrong retained native base",bad)
 bad=s;bad.WAN6.Coverage=false;refuse("missing WAN coverage",bad)
 bad=s;bad.ObservedAt=1500;refuse("stale",bad)
 bad=s;bad.Rules6+="\n12105: from all fwmark 0x50000/0xf0000 lookup wgc5";refuse("foreign reserved rule",bad)
 bad=s;bad.Inventory.VPNRules=append(append([]inventory.VPNRule(nil),s.Inventory.VPNRules...),inventory.VPNRule{Enabled:true,LocalIPv4:"192.0.2.12",Interface:"wan"});refuse("enabled removed rule",bad)
}

func TestPartialRemovalRealSingleNativeAndOverlay(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p:=cleanBootstrapFixture(t)
  var a runtime.Record
  if overlay{f,files,g,p,a=removalFixture(t)}else{
   s:=intentSample(t,f,p,1000);i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
   v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
   st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)};a=*st
  }
  files.raw="<0>Online>192.0.2.10>>WGC1"+secondHost;delete(f.k.nativeBase,"192.0.2.10");f.k.now=1900
  s:=discovery.Read(ctx,f.k,files,1900);n:=f.k.writes
  q,e:=PreparePartialRemoval(p,integrationBoot,a,s,a.LAN,1900)
  mode:=RetirementForwardOnly;if overlay{mode=RetirementRestorable}
  if e!=nil||q.Scope.Mode!=mode||len(q.Scope.Removed)!=1||q.After.Kernel.Assignments[0].IP!="192.0.2.11"||q.After.LastSampleUnix!=a.LastSampleUnix||f.k.writes!=n{t.Fatal(q,e)}
  if overlay&&len(q.Delete.IPv6)!=0{t.Fatal("shared IPv6 rule deleted")}
 }
}

func TestPartialRemovalMultipleRetainedHostsAndSharedWAN(t *testing.T){
 _,p,a,s:=partialPlanningFixture(t,"wan","wan","wan","wgc2","wgc3")
 // Keep both 10 and 11, including their exact owned main overlays.
 s.Inventory.VPNRules[1].Enabled=true
 s.Inventory.Hosts=append(s.Inventory.Hosts,inventory.Host{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc2"})
 s.Rules4+="\n11211: from 192.0.2.11 lookup wgc2"
 q,e:=PreparePartialRemoval(p,integrationBoot,a,s,a.LAN,1600)
 if e!=nil||q.Scope.Mode!=RetirementRestorable||len(q.Scope.Retained)!=2||len(q.Scope.Removed)!=1||len(q.Delete.IPv4)!=1||len(q.Delete.IPv6)!=0||len(q.After.Kernel.Ledger.IPv6)!=1||q.After.Kernel.Ledger.IPv6[0].Table!="main"||!reflect.DeepEqual(q.Firewall.AffectedMACs,[]string{"02:00:00:00:00:12"}){t.Fatal(q,e)}
 for _,h:=range q.Scope.Retained{ip:=h.Assignment.IP;if q.After.Projection.IPv4Overrides[ip]!="main"||q.After.Projection.IPv4ExpectedEgress[ip]!="ppp0"||!reflect.DeepEqual(q.After.Decisions[ip],a.Decisions[ip]){t.Fatal(h)}}
 bad:=s;bad.WAN4.Interface="eth1"
 if v,e:=PreparePartialRemoval(p,integrationBoot,a,bad,a.LAN,1600);e==nil||v.ApplyEnabled{t.Fatal("retained WAN migration accepted",v,e)}
}
