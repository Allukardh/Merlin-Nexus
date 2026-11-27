package cycle

import(
 "context"
 "encoding/json"
 "os"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)
func TestActivationCommitAndNativePreservation(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=activationFixture(t)
 s:=intentSample(t,f,p,1900)
 r,e:=g.InspectActivation(ctx,p,s);if e!=nil{t.Fatal(e)}
 _,want,e:=DecodeActivation(r);if e!=nil{t.Fatal(e)}
 out,e:=g.Activate(ctx,f.ctl,p,s,false);if e!=nil||!out.Complete||!out.Committed{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
 if files.raw!=firstHost+secondHost||f.k.nativeBase["192.0.2.10"]!="wgc1"||f.k.nativeBase["192.0.2.11"]!="wgc2"||len(f.k.rules["-4"])!=0{t.Fatal("native preference changed")}
}
func TestActivationGuardedRuleFailureAndImmutableResume(t *testing.T){
 ctx:=context.Background();f,files,g,p,idle:=activationFixture(t)
 s:=intentSample(t,f,p,1900);f.k.fail6=true
 out,e:=g.Activate(ctx,f.ctl,p,s,false)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatalf("%+v %v",out,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="activate_rules"{t.Fatalf("%+v %v",j,e)}
 _,want,e:=DecodeActivation(*j);if e!=nil{t.Fatal(e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,&idle){t.Fatal("idle changed",e)}
 n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary recovery accepted",e)}
 if _,e=g.Activate(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("new activation accepted",e)}
 raw:=files.raw;files.raw+="<0>Other>192.0.2.99>>WGC1"
 if _,e=g.Activate(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed intent accepted",e)}
 files.raw=raw
 f.k.rules["-6"][12103]=[]string{"from","all","fwmark","0x30000/0xf0000","lookup","wgc3"}
 if _,e=g.Activate(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("foreign rule accepted",e)}
 delete(f.k.rules["-6"],12103)
 f.k.now=2300
 if _,e=g.Activate(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("stale sample accepted",e)}
 s=intentSample(t,f,p,2310)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Activate(ctx,f.ctl,p,s,true)}()
 out,e=g.Activate(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}
func TestActivationInterruptedBoundaries(t *testing.T){
 for _,tc:=range []struct{phase,bin,op,chain,jump string}{
  {"activate_prepare","ip6tables","-N","NX6FA",""},
  {"activate_guard","ip6tables","-I","FORWARD","NX6TX"},
  {"activate_attach","ip6tables","-I","PREROUTING","NX6MA"},
  {"activate_release","ip6tables","-D","FORWARD","NX6TX"},
  {"activate_cleanup","ip6tables","-X","NX6TX",""},
 }{t.Run(tc.phase,func(t *testing.T){
  ctx:=context.Background();f,_,g,p,_:=activationFixture(t)
  s:=intentSample(t,f,p,1900)
  f.k.crashBinary=tc.bin;f.k.crashOperation=tc.op;f.k.crashChain=tc.chain;f.k.crashJump=tc.jump
  func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Activate(ctx,f.ctl,p,s,false)}()
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!=tc.phase{t.Fatalf("%+v %v",j,e)}
  _,want,e:=DecodeActivation(*j);if e!=nil{t.Fatal(e)}
  out,e:=g.Activate(ctx,f.ctl,p,s,true)
  if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
  assertForwardCommit(t,f,want)
 })}
}
func TestActivationLostGuardAndPersistBoundary(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=activationFixture(t)
 s:=intentSample(t,f,p,1900);f.k.fail6=true
 if _,e:=g.Activate(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.Activate(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost guard accepted",e)}
 f,_,g,p,_=activationFixture(t);s=intentSample(t,f,p,1900)
 f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Activate(ctx,f.ctl,p,s,false)}()
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="activate_release"{t.Fatalf("%+v %v",j,e)}
 _,want,e:=DecodeActivation(*j);if e!=nil{t.Fatal(e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,want){t.Fatal("active not persisted",e)}
 j.Phase="activate_persist";if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 out,e:=g.Activate(ctx,f.ctl,p,s,true);if e!=nil||!out.Complete||!out.Committed{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}

func TestObservedIdleActivationBinding(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,_:=activationFixture(t)
 s:=intentSample(t,f,p,1900)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_activation"{t.Fatal(i,e)}
 n:=f.k.writes
 bad:=i;bad.CommittedDigest="wrong"
 if _,e=g.ActivateObserved(ctx,f.ctl,p,s,false,bad);e==nil||f.k.writes!=n{t.Fatal("changed idle digest accepted",e)}
 bad=i;bad.LAN.Interface="wrong"
 if _,e=g.ActivateObserved(ctx,f.ctl,p,s,false,bad);e==nil||f.k.writes!=n{t.Fatal("changed idle LAN accepted",e)}
 f.k.fail6=true
 if _,e=g.ActivateObserved(ctx,f.ctl,p,s,false,i);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal("expected guarded failure",e)}
 s=intentSample(t,f,p,1910)
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_activation"||i.PendingDigest==""{t.Fatal(i,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
 _,want,e:=DecodeActivation(*j);if e!=nil{t.Fatal(e)}
 j.UpdatedUnix++
 data,e:=json.Marshal(j);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(f.ctl.Journal.Path,data,0600);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.ActivateObserved(ctx,f.ctl,p,s,true,i);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed idle journal accepted",e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 bad=i;bad.PendingDigest=""
 if _,e=g.ActivateObserved(ctx,f.ctl,p,s,true,bad);e==nil||f.k.writes!=n{t.Fatal("unbound idle recovery accepted",e)}
 out,e:=g.ActivateObserved(ctx,f.ctl,p,s,true,i);if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertForwardCommit(t,f,want)
}
