package cycle

import(
 "context"
 "errors"
 "testing"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func TestRetirementRollbackAndRetry(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 out,e:=g.RollbackRetirement(ctx,f.ctl,p)
 if e!=nil||!out.Restored||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,prior)
 if files.raw!="<0>Online>192.0.2.10>>WGC1"||f.k.nativeBase["192.0.2.10"]!=""{t.Fatal("native selection reverted")}
 f.k.nativeReturnWrong6=false;f.k.now=1610
 r,e:=(retirementGate{g,p}).Prepare(ctx);if e!=nil{t.Fatal(e)}
 _,want,e:=DecodeRetirement(r);if e!=nil{t.Fatal(e)}
 v,e:=g.Retire(ctx,f.ctl,p,false)
 if e!=nil||!v.Committed||!v.Complete{t.Fatalf("%+v %v",v,e)}
 assertRetired(t,f,files,want)
}
func TestRetirementRollbackRepeatedInterruption(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected rule interruption")}}();_,_=g.RollbackRetirement(ctx,f.ctl,p)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_rollback"||!f.k.guarded(){t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 if _,e=g.Retire(ctx,f.ctl,p,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("forward consumed rollback",e)}
 raw:=files.raw;files.raw+="<0>Other>192.0.2.11>>WGC1"
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed intent accepted",e)}
 files.raw=raw
 f.k.rules["-6"][12103]=[]string{"from","all","fwmark","0x30000/0xf0000","lookup","wgc3"}
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("foreign rule accepted",e)}
 delete(f.k.rules["-6"],12103)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="PREROUTING";f.k.crashJump=prior.Kernel.Chains[2].Name
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected attach interruption")}}();_,_=g.RollbackRetirement(ctx,f.ctl,p)}()
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected release interruption")}}();_,_=g.RollbackRetirement(ctx,f.ctl,p)}()
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_rollback_release"{t.Fatalf("%+v %v",j,e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-X";f.k.crashChain="NX6TX";f.k.crashJump=""
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected cleanup interruption")}}();_,_=g.RollbackRetirement(ctx,f.ctl,p)}()
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_rollback_cleanup"{t.Fatalf("%+v %v",j,e)}
 out,e:=g.RollbackRetirement(ctx,f.ctl,p)
 if e!=nil||!out.Restored||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,prior)
}
func TestRetirementRollbackLostGuardAndCommittedIdleRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost guard accepted",e)}
 f,_,g,p,_=retireFixture(t)
 f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected release interruption")}}();_,_=g.Retire(ctx,f.ctl,p,false)}()
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_release"{t.Fatalf("%+v %v",j,e)}
 before,e:=f.store.Load(integrationBoot);if e!=nil||before==nil||!before.Idle{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("committed idle reverted",e)}
 after,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(before,after){t.Fatal("idle changed",e)}
 // Even a persisted-before-release journal is not eligible.
 j.Phase="retire_persist";if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("persist boundary accepted",e)}
 v,e:=g.Retire(ctx,f.ctl,p,true);if e!=nil||!v.Complete||!v.Committed{t.Fatalf("%+v %v",v,e)}
}
func TestRetirementRollbackBeforePolicyWritesRefused(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=retireFixture(t)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected guard interruption")}}();_,_=g.Retire(ctx,f.ctl,p,false)}()
 n:=f.k.writes
 if _,e:=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("early rollback accepted",e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatal("prior changed",e)}
 x,_:=runtime.Digest(prior);y,_:=runtime.Digest(*st);if x!=y{t.Fatal("digest changed")}
}

func TestRetirementRollbackFromMixedRuleDeletion(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=retireFixture(t)
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected delete interruption")}}();_,_=g.Retire(ctx,f.ctl,p,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_rules"||len(f.k.rules["-4"])!=0||len(f.k.rules["-6"])!=1{t.Fatalf("mixed deletion %+v %v",j,e)}
 out,e:=g.RollbackRetirement(ctx,f.ctl,p)
 if e!=nil||!out.Restored||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,prior)
 if files.raw!="<0>Online>192.0.2.10>>WGC1"{t.Fatal("native edit reverted")}
}
func TestRetirementRollbackRequiresPriorRouteProof(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 f.k.priorRouteWrong6=true
 out,e:=g.RollbackRetirement(ctx,f.ctl,p)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Restored||out.Complete||!f.k.guarded(){t.Fatalf("unverified prior release %+v %v",out,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_rollback"{t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 if _,e=g.RollbackRetirement(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("unverified prior mutated on retry",e)}
 f.k.priorRouteWrong6=false
 out,e=g.RollbackRetirement(ctx,f.ctl,p)
 if e!=nil||!out.Restored||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,prior)
}
