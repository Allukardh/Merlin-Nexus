package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func partialProofFixture(t *testing.T,overlay bool)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 ctx:=context.Background();f,files,g,p:=cleanBootstrapFixture(t)
 var a runtime.Record
 if overlay{f,files,g,p,a=removalFixture(t)}else{
  s:=intentSample(t,f,p,1000);i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
  st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)};a=*st
 }
 files.raw="<0>Online>192.0.2.10>>WGC1"+secondHost;delete(f.k.nativeBase,"192.0.2.10");f.k.now=1900
 return f,files,g,p,a
}
func TestPartialRemovalProofBoundaries(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,a:=partialProofFixture(t,overlay)
  r:=&retirementProofRunner{k:f.k};g.Runner=r
  n:=f.k.writes
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p)
  if e!=nil||v.Plan==nil||!v.Routes.Complete||v.ApplyEnabled||v.Routes.ApplyEnabled||len(v.Routes.Removed.Devices)!=1||len(v.Routes.Retained.Devices)!=1||f.k.writes!=n{t.Fatal(v,e)}
  q:=*v.Plan
  rem,keep:=v.Routes.Removed.Devices[0],v.Routes.Retained.Devices[0]
  want:="ppp0";if overlay{want="wgc2"}
  if rem.IP!="192.0.2.10"||rem.IPv4.ExpectedEgress!=want||len(rem.PriorMarkedIPv6)==0||len(rem.NativeIPv6)==0||keep.IP!="192.0.2.11"||keep.Destination!="wgc2"{t.Fatal(rem,keep)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
  if files.raw!="<0>Online>192.0.2.10>>WGC1"+secondHost{t.Fatal("native intent changed")}
  // Independently verify restoration, not a hypothetical native rollback.
  f.k.nativeReturnWrong6=true
  out,e:=g.verifyPartialRemovalRoutes(ctx,q,true,true)
  if overlay{if e!=nil||!out.Complete||len(out.Removed.Devices[0].NativeIPv6)!=0{t.Fatal(out,e)}}else if e==nil||out.Complete{t.Fatal("native-dependent rollback proof",out,e)}
  f.k.nativeReturnWrong6=false
  // Fixture-only guarded rule convergence, not a partial removal executor.
  d:=firewall.Driver{Runner:f.k}
  for _,v:=range q.Firewall.Temporary{if e=d.Stage(ctx,v);e!=nil{t.Fatal(e)};if e=d.AttachFirst(ctx,v);e!=nil{t.Fatal(e)}}
  if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V4,a.Kernel.Ledger.IPv4,q.After.Kernel.Ledger.IPv4);e!=nil{t.Fatal(e)}
  if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V6,a.Kernel.Ledger.IPv6,q.After.Kernel.Ledger.IPv6);e!=nil{t.Fatal(e)}
  n=f.k.writes
  out,e=g.verifyPartialRemovalRoutes(ctx,q,false,false)
  if e!=nil||!out.Complete||out.Removed.Devices[0].IPv4.ExpectedEgress!="ppp0"||len(out.Removed.Devices[0].PriorMarkedIPv6)!=0||out.Retained.Devices[0].Destination!="wgc2"||f.k.writes!=n{t.Fatal(out,e)}
  for _,v:=range r.calls{if strings.HasPrefix(v,"ping"){t.Fatal("packet probe",v)}}
 }
}

func TestPartialRemovalInspectionRefusesRouteAndOwnershipChanges(t *testing.T){
 ctx:=context.Background();f,files,g,p,a:=partialProofFixture(t,true)
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 n:=f.k.writes
 refuse:=func(label string){t.Helper();v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e==nil||v.Plan!=nil||v.Routes.Complete||v.ApplyEnabled||f.k.writes!=n{t.Fatal(label,v,e)}}
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 refuse("busy lock");if e=lock.Release();e!=nil{t.Fatal(e)}
 if len(r.calls)!=0{t.Fatal("busy lock reached runner")}
 for _,src:=range []string{"2001:db8::10","2001:db8::11"}{
  r.onRoute=func(args []string)(string,bool){if args[0]=="-6"&&args[5]==src{return "2606:4700:4700::1111 dev wgc5 table wgc5",true};return "",false}
  refuse("wrong removed or retained route")
 }
 r.onRoute=func(args []string)(string,bool){files.raw+="<0>Other>192.0.2.99>>WGC3";return "",false}
 refuse("intent changed during proof");files.raw="<0>Online>192.0.2.10>>WGC1"+secondHost;r.onRoute=nil
 slot:="A";if a.Kernel.Slot=="A"{slot="B"}
 f.k.tables["iptables/filter"].chains["NX4F"+slot]=nil;refuse("foreign staged name")
 delete(f.k.tables["iptables/filter"].chains,"NX4F"+slot)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Plan==nil||!v.Routes.Complete{t.Fatal(v,e)}
 q:=*v.Plan
 q.Scope.Mode=RetirementForwardOnly
 if out,e:=g.verifyPartialRemovalRoutes(ctx,q,true,false);e==nil||out.Complete{t.Fatal("tampered mode",out,e)}
 q=*v.Plan;q.After.LastSampleUnix++
 if out,e:=g.verifyPartialRemovalRoutes(ctx,q,true,false);e==nil||out.Complete{t.Fatal("tampered history",out,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
}
func TestPartialRemovalInspectionRefusesPendingJournal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=partialProofFixture(t,true)
 // Existing legacy removal can produce a pending journal; the new
 // inspection must never reinterpret or adopt it.
 s:=intentSample(t,f,p,1900)
 f.k.crashBinary="iptables";f.k.crashOperation="-I";f.k.crashChain="FORWARD"
 a,e:=f.store.Load(integrationBoot);if e!=nil||a==nil{t.Fatal(e)}
 slot:="A";if a.Kernel.Slot=="A"{slot="B"};f.k.crashJump="NX4F"+slot
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected legacy interruption")}}();_,_=runHistoricalRemoval(ctx,g,f.ctl,p,s)}()
 n:=f.k.writes
 if v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||v.Plan!=nil||v.Routes.Complete||f.k.writes!=n{t.Fatal(v,e)}
}
