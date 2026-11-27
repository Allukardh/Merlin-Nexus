package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
const thirdPreference="<1>Online>192.0.2.10>>WGC3"
func actualPreferenceFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p:=overlayIntentFixture(t)
 f.k.thirdTunnel=true
 files.raw=thirdPreference
 f.k.nativeBase["192.0.2.10"]="wgc3"
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||st.Kernel.Assignments[0].Destination!="wgc2"||st.Projection.IPv4Overrides["192.0.2.10"]!="wgc2"{t.Fatalf("prior %+v %v",st,e)}
 return f,files,g,p,*st
}
func TestActualPreferenceRollbackAndRetry(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=actualPreferenceFixture(t)
 s:=intentSample(t,f,p,1600)
 f.k.fail6=true
 v,e:=g.Execute(ctx,f.ctl,p,s)
 if e==nil||!v.RolledBack||v.RecoveryRequired{t.Fatalf("rollback %+v %v",v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatalf("prior %+v %v",st,e)}
 if files.raw!=thirdPreference||f.k.nativeBase["192.0.2.10"]!="wgc3"{t.Fatal("native preference reverted")}
 s=intentSample(t,f,p,1610)
 v,e=g.Execute(ctx,f.ctl,p,s)
 if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 st,e=f.store.Load(integrationBoot)
 if e!=nil||st==nil||st.Preferred["192.0.2.10"]!="wgc3"||st.Kernel.Assignments[0].Destination!="wgc3"||len(st.Kernel.Ledger.IPv4)!=0||st.Decisions["192.0.2.10"].LastSwitchUnix!=1610{t.Fatalf("commit %+v %v",st,e)}
}
func TestActualPreferenceInterruptedRollback(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=actualPreferenceFixture(t)
 s:=intentSample(t,f,p,1600);f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv6"{t.Fatalf("%+v %v",j,e)}
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatalf("prior %+v %v",st,e)}
 if files.raw!=thirdPreference||f.k.nativeBase["192.0.2.10"]!="wgc3"{t.Fatal("native preference reverted")}
}
func TestNativeOnlyPreferenceChangeRefusesWithoutWrites(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 files.raw="<1>Online>192.0.2.10>>WGC2";f.k.nativeBase["192.0.2.10"]="wgc2"
 s:=intentSample(t,f,p,1300);n:=f.k.writes
 if _,e:=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("native-only rollback not proved: %v",e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("unexpected journal %+v %v",j,e)}
}
