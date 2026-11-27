package cycle

import(
 "context"
 "errors"
 "reflect"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
)
type changingFiles struct{raw string}
func(f *changingFiles)ReadFile(p string)([]byte,error){
 if p==inventory.VPNDirectorPrimary{return []byte(f.raw),nil}
 return (integrationFiles{}).ReadFile(p)
}
const firstHost="<1>Online>192.0.2.10>>WGC1"
const secondHost="<1>Other>192.0.2.11>>WGC2"
func intentExecutionFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile){
 t.Helper()
 ctx:=context.Background();f:=newRecoveryFixture(t)
 files:=&changingFiles{raw:firstHost};f.gate.Files=files
 f.k.nativeBase=map[string]string{"192.0.2.10":"wgc1"}
 q,o:=f.bootstrap(t)
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 v,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)
 if e!=nil||!v.Committed{t.Fatalf("bootstrap %+v %v",v,e)}
 return f,files,IntentGate{MetadataGate:MetadataGate{Runner:f.k,Files:files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock},Target4:o.Target4,Target6:o.Target6},o.Profile
}
func intentSample(t *testing.T,f recoveryFixture,p config.AdaptiveProfile,now int64)health.Sample{
 t.Helper();f.k.now=now
 s:=discovery.Read(context.Background(),f.k,f.gate.Files,now-20)
 m,e:=health.Measure(context.Background(),f.k,p,s,func()time.Time{return time.Unix(now-10,0)});if e!=nil{t.Fatal(e)}
 return health.Sample{Snapshot:s,Result:m}
}
func TestIntentAdditionRollbackAndRetry(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 old,e:=f.store.Load(integrationBoot);if e!=nil||old==nil{t.Fatal(e)}
 files.raw+=secondHost
 // Native Director source has changed, but firmware rule not yet present.
 s:=intentSample(t,f,p,1300)
 n:=f.k.writes
 if _,e=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("missing native rule accepted %v",e)}
 f.k.nativeBase["192.0.2.11"]="wgc2"
 delete(f.k.nativeBase,"192.0.2.10")
 s=intentSample(t,f,p,1305)
 if _,e=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("missing retained native base accepted %v",e)}
 f.k.nativeBase["192.0.2.10"]="wgc1"
 s=intentSample(t,f,p,1310)
 f.k.fail6=true
 v,e:=g.Execute(ctx,f.ctl,p,s)
 if e==nil||!v.RolledBack||v.RecoveryRequired{t.Fatalf("rollback %+v %v",v,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,old){t.Fatalf("prior changed %+v %v",got,e)}
 s=intentSample(t,f,p,1320)
 v,e=g.Execute(ctx,f.ctl,p,s)
 if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 got,e=f.store.Load(integrationBoot);if e!=nil||got==nil||len(got.Kernel.Assignments)!=2||got.Kernel.Assignments[0]!=old.Kernel.Assignments[0]||got.Kernel.Assignments[1].Destination!="wgc2"||got.IntentFingerprint==old.IntentFingerprint{t.Fatalf("commit %+v %v",got,e)}
 if !reflect.DeepEqual(got.Decisions["192.0.2.10"],old.Decisions["192.0.2.10"]){t.Fatal("unchanged history altered")}
}
func TestIntentInterruptedJournalRefusesOrdinaryRecovery(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 old,e:=f.store.Load(integrationBoot);if e!=nil||old==nil{t.Fatal(e)}
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300);f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Transition.PreviousIntentFingerprint!=old.IntentFingerprint||j.Transition.IntentFingerprint==old.IntentFingerprint{t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("ordinary recovery accepted changed intent %v",e)}
}
func overlayIntentFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile){
 t.Helper()
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 f.k.lost=true
 s:=intentSample(t,f,p,1300);cur:=discovery.Read(ctx,f.k,f.gate.Files,1300)
 a:=preflight.Audit(ctx,f.k,cur,prior.Kernel.Ledger,prior.Kernel.Chains);if !a.Ready{t.Fatal(a.Issues)}
 q,e:=Prepare(p,integrationBoot,prior,s,cur,a.LAN,1300);if e!=nil||q.Action!="switch"{t.Fatalf("%+v %v",q,e)}
 o:=&observer.Observer{Runner:f.k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:g.Target4,Target6:g.Target6}
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 v,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req);if e!=nil||!v.Committed{t.Fatalf("%+v %v",v,e)}
 prior,e=f.store.Load(integrationBoot);if e!=nil||prior==nil||prior.Projection.IPv4Overrides["192.0.2.10"]!="wgc2"{t.Fatal("expected override",e)}
 files.raw="<1>Online>192.0.2.10>>WGC2";f.k.nativeBase["192.0.2.10"]="wgc2";f.k.lost=false
 return f,files,g,p
}
func TestIntentOverlayOnlyExecution(t *testing.T){
 ctx:=context.Background();f,_,g,p:=overlayIntentFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 s:=intentSample(t,f,p,1600)
 v,e:=g.Execute(ctx,f.ctl,p,s)
 if e!=nil||!v.Committed{t.Fatalf("overlay %+v %v",v,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil||!reflect.DeepEqual(got.Kernel.Assignments,prior.Kernel.Assignments)||len(got.Kernel.Ledger.IPv4)!=0||got.Preferred["192.0.2.10"]!="wgc2"{t.Fatalf("%+v %v",got,e)}
 if got.Decisions["192.0.2.10"].LastSwitchUnix!=prior.Decisions["192.0.2.10"].LastSwitchUnix{t.Fatal("administrative change counted as switch")}
}
func TestNativeBaseStrictSelector(t *testing.T){
 for _,raw:=range []string{"11210: from 192.0.2.10 lookup wgc1","11210: from 192.0.2.10/32 lookup wgc1"}{if e:=exactNativeBase(raw,"192.0.2.10","wgc1");e!=nil{t.Fatal(e)}}
 for _,raw:=range []string{"9001: from 192.0.2.10 lookup wgc1","11210: from 192.0.2.10 lookup wgc2","11210: from 192.0.2.10 fwmark 1 lookup wgc1","11210: from 192.0.2.10 lookup wgc1\n11211: from 192.0.2.10 lookup wgc1"}{if e:=exactNativeBase(raw,"192.0.2.10","wgc1");e==nil{t.Fatalf("accepted %q",raw)}}
}

func TestIntentOverlayRollbackPreservesNativePreference(t *testing.T){
 ctx:=context.Background();f,files,g,p:=overlayIntentFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 s:=intentSample(t,f,p,1600)
 f.k.crashBinary="iptables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX4FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected overlay interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv4"||len(f.k.rules["-4"])!=0{t.Fatalf("expected overlay removal interruption %+v %v",j,e)}
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,prior){t.Fatalf("prior changed %+v %v",st,e)}
 if f.k.nativeBase["192.0.2.10"]!="wgc2"||files.raw!="<1>Online>192.0.2.10>>WGC2"{t.Fatal("native preference reverted")}
 s=intentSample(t,f,p,1610)
 v,e:=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 st,e=f.store.Load(integrationBoot);if e!=nil||st==nil||len(st.Kernel.Ledger.IPv4)!=0||!reflect.DeepEqual(st.Kernel.Assignments,prior.Kernel.Assignments){t.Fatalf("%+v %v",st,e)}
}
