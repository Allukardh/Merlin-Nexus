package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func removalFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p:=overlayIntentFixture(t)
 // Retain the first host's adaptive WGC2 overlay while adding another
 // host on WGC2, so the IPv6 policy rule is shared by both identities.
 files.raw=firstHost+secondHost
 f.k.nativeBase["192.0.2.10"]="wgc1"
 f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1600)
 v,e:=g.Execute(context.Background(),f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("addition %+v %v",v,e)}
 prior,e:=f.store.Load(integrationBoot)
 if e!=nil||prior==nil||len(prior.Kernel.Assignments)!=2||len(prior.Kernel.Ledger.IPv6)!=1||prior.Projection.IPv4Overrides["192.0.2.10"]!="wgc2"{t.Fatalf("prior %+v %v",prior,e)}
 files.raw=secondHost
 delete(f.k.nativeBase,"192.0.2.10")
 return f,files,g,p,*prior
}
func assertNativeRemoval(t *testing.T,f recoveryFixture,prior runtime.Record){
 t.Helper()
 st,e:=f.store.Load(integrationBoot)
 if e!=nil||st==nil||len(st.Kernel.Assignments)!=1||st.Kernel.Assignments[0]!=prior.Kernel.Assignments[1]||len(st.Kernel.Ledger.IPv4)!=0||!reflect.DeepEqual(st.Kernel.Ledger.IPv6,prior.Kernel.Ledger.IPv6)||!reflect.DeepEqual(st.Decisions["192.0.2.11"],prior.Decisions["192.0.2.11"]){t.Fatalf("removed policy %+v %v",st,e)}
 if _,ok:=st.Decisions["192.0.2.10"];ok{t.Fatal("removed history retained")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("journal %+v %v",j,e)}
}
func TestNativeRemovalVerifiesBothFamiliesAndRollsBack(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 // Stale native selector must stop before any mutation.
 f.k.nativeBase["192.0.2.10"]="wgc1";n:=f.k.writes
 if _,e:=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("stale native selector accepted %v",e)}
 delete(f.k.nativeBase,"192.0.2.10")
 s=intentSample(t,f,p,1910);f.k.nativeReturnWrong6=true
 v,e:=g.Execute(ctx,f.ctl,p,s)
 if e==nil||!v.RolledBack||v.RecoveryRequired{t.Fatalf("native IPv6 mismatch %+v %v",v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatalf("rollback %+v %v",st,e)}
 if files.raw!=secondHost||f.k.nativeBase["192.0.2.10"]!=""{t.Fatal("native edit reverted")}
 f.k.nativeReturnWrong6=false;s=intentSample(t,f,p,1920)
 v,e=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 assertNativeRemoval(t,f,prior)
}
func TestNativeRemovalInterruptedRollback(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 slot:="A";if prior.Kernel.Slot=="A"{slot="B"}
 f.k.crashBinary="iptables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX4F"+slot
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv4"{t.Fatalf("%+v %v",j,e)}
 saved:=f.k.rules["-6"][12102];delete(f.k.rules["-6"],12102);n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing shared rule accepted %v",e)}
 f.k.rules["-6"][12102]=saved
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior)||files.raw!=secondHost{t.Fatalf("rollback %+v %v",st,e)}
 s=intentSample(t,f,p,1910)
 v,e:=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 assertNativeRemoval(t,f,prior)
}
func TestNativeRemovalCommittedReleaseRequiresNativePostcondition(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="unguard"{t.Fatalf("%+v %v",j,e)}
 f.k.nativeReturnWrong6=true;n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("bad native route accepted %v",e)}
 f.k.nativeReturnWrong6=false
 out,e:=g.Recover(ctx,f.ctl);if e!=nil||!out.Cleared||out.Side!=control.AfterSide||len(out.Released)!=1{t.Fatalf("%+v %v",out,e)}
 assertNativeRemoval(t,f,prior)
}
func TestLastNativeRemovalStillGated(t *testing.T){
 ctx:=context.Background();f,files,g,p:=overlayIntentFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10")
 s:=intentSample(t,f,p,1600);n:=f.k.writes
 if _,e:=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("last host removal accepted %v",e)}
}
