package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)
func TestIntentRecoveryInterruptedAddition(t *testing.T){
 ctx:=context.Background()
 f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300);f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv6"{t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 // Another edit is not part of this recovery.
 original:=files.raw;files.raw+="<0>Disabled>192.0.2.99>>WGC2"
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("changed native intent accepted %v",e)}
 files.raw=original
 // Retained native policy must also be intact.
 delete(f.k.nativeBase,"192.0.2.10")
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing native rule accepted %v",e)}
 f.k.nativeBase["192.0.2.10"]="wgc1"
 // Missing shared reserved policy is not a known cutover effect.
 saved:=f.k.rules["-6"][12101];delete(f.k.rules["-6"],12101)
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing shared rule accepted %v",e)}
 f.k.rules["-6"][12101]=saved
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,prior){t.Fatalf("prior changed %+v %v",got,e)}
 if files.raw!=original||f.k.nativeBase["192.0.2.11"]!="wgc2"{t.Fatal("native edit reversed")}
 s=intentSample(t,f,p,1320)
 v,e:=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
}
func TestIntentRecoveryCommittedRelease(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300)
 // Fail before the second temporary guard removal. The full fixture
 // matches chain parent; the old final detach is earlier, so target
 // the guard by its exact deletion arguments.
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="unguard"{t.Fatalf("%+v %v",j,e)}
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil||len(prior.Kernel.Assignments)!=2{t.Fatalf("%+v %v",prior,e)}
 n:=f.k.writes
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("ordinary recovery accepted %v",e)}
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||out.Side!=control.AfterSide||out.RolledBack||len(out.Released)!=1{t.Fatalf("%+v %v",out,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,prior){t.Fatalf("committed state changed %+v %v",got,e)}
 d:=firewall.Driver{Runner:f.k}
 for _,c:=range got.Kernel.Chains{v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||!v.First{t.Fatalf("%+v %v",v,e)}}
}
