package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func forwardFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p:=intentExecutionFixture(t)
 a,e:=f.store.Load(integrationBoot);if e!=nil||a==nil{t.Fatal(e)}
 files.raw="<1>Online>192.0.2.10>>WGC2"
 f.k.nativeBase["192.0.2.10"]="wgc2"
 return f,files,g,p,*a
}
func assertForwardCommit(t *testing.T,f recoveryFixture,want runtime.Record){
 t.Helper()
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil||!reflect.DeepEqual(*got,want){t.Fatalf("committed %+v %v",got,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("journal %+v %v",j,e)}
 d:=firewall.Driver{Runner:f.k}
 for _,c:=range got.Kernel.Chains{v,e:=d.Inspect(context.Background(),c);if e!=nil||!v.Complete||!v.First{t.Fatalf("final chain %+v %v",v,e)}}
 for _,tab:=range f.k.tables{for n:=range tab.chains{if n=="NX4TX"||n=="NX6TX"{t.Fatal("temporary chain retained")}}}
}
func TestForwardNativeOnlyCommit(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 q,e:=g.InspectForward(ctx,p,s);if e!=nil{t.Fatal(e)}
 _,want,e:=DecodeForward(q);if e!=nil{t.Fatal(e)}
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,false)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
 if files.raw!="<1>Online>192.0.2.10>>WGC2"||f.k.nativeBase["192.0.2.10"]!="wgc2"{t.Fatal("native preference changed")}
}
func TestForwardRepeatedRuleFailureResumesImmutableTarget(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=forwardFixture(t)
 s:=intentSample(t,f,p,1300);f.k.fail6=true
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,false)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatalf("%+v %v",out,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="forward_rules"{t.Fatalf("%+v %v",j,e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil||!reflect.DeepEqual(*got,prior){t.Fatal("prior record changed",e)}
 n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary rollback accepted",e)}
 raw:=files.raw;files.raw+="<0>Disabled>192.0.2.99>>WGC1"
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed intent accepted",e)}
 files.raw=raw
 f.k.rules["-6"][12103]=[]string{"from","all","fwmark","0x30000/0xf0000","lookup","wgc3"}
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("foreign rule accepted",e)}
 delete(f.k.rules["-6"],12103)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,true)}()
 s=intentSample(t,f,p,1310)
 out,e=g.ExecuteForward(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}
func TestForwardAttachAndReleaseResume(t *testing.T){
 for _,tc:=range []struct{phase,bin,op,chain,jump string}{
  {"forward_attach","ip6tables","-D","PREROUTING","NX6MA"},
  {"forward_release","ip6tables","-D","FORWARD","NX6TX"},
  {"forward_cleanup","ip6tables","-X","NX6MA",""},
 }{t.Run(tc.phase,func(t *testing.T){
  ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
  s:=intentSample(t,f,p,1300)
  f.k.crashBinary=tc.bin;f.k.crashOperation=tc.op;f.k.crashChain=tc.chain;f.k.crashJump=tc.jump
  func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!=tc.phase{t.Fatalf("%+v %v",j,e)}
  _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
  out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true)
  if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
  assertForwardCommit(t,f,want)
 })}
}
func TestForwardLostGuardAndStaleSampleRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300);f.k.fail6=true
 if _,e:=g.ExecuteForward(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 f.k.now=1700;n:=f.k.writes
 if _,e:=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("stale evidence accepted",e)}
 s=intentSample(t,f,p,1710)
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost guard accepted",e)}
}

func TestForwardSharedRuleAndRetainedClient(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 const retained="<1>Other>192.0.2.11>>WGC1"
 files.raw=firstHost+retained;f.k.nativeBase["192.0.2.11"]="wgc1"
 s:=intentSample(t,f,p,1300)
 v,e:=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("addition %+v %v",v,e)}
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil||len(prior.Kernel.Ledger.IPv6)!=1{t.Fatalf("prior %+v %v",prior,e)}
 files.raw="<1>Online>192.0.2.10>>WGC2"+retained;f.k.nativeBase["192.0.2.10"]="wgc2"
 s=intentSample(t,f,p,1600);f.k.fail6=true
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatalf("expected incomplete rule convergence %v",e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 if !reflect.DeepEqual(j.Firewall.After.AffectedMACs,[]string{"02:00:00:00:00:10"})||!reflect.DeepEqual(want.Decisions["192.0.2.11"],prior.Decisions["192.0.2.11"])||want.Kernel.Assignments[1]!=prior.Kernel.Assignments[1]{t.Fatal("retained device changed")}
 saved:=f.k.rules["-6"][12101];if saved==nil{t.Fatal("shared rule removed")}
 delete(f.k.rules["-6"],12101);n:=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing shared rule accepted %v",e)}
 f.k.rules["-6"][12101]=saved
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true);if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
 if !reflect.DeepEqual(f.k.rules["-6"][12101],saved){t.Fatal("shared rule changed")}
}
func TestForwardPersistedBeforeReleaseJournalResume(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="forward_release"{t.Fatalf("%+v %v",j,e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 // Reproduce a crash after state rename and before phase write-ahead.
 j.Phase="forward_persist"
 if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}
func TestForwardPartialGuardResumesWithReceipts(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="forward_guard"{t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("new writer accepted %v",e)}
 if len(j.Forward.Guards)!=2||j.Forward.Guards[0].Status!="attached"||j.Forward.Guards[1].Status!="started"{t.Fatal("unexpected guard receipts")}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 // Repeat interruption at the second insertion, then complete.
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected repeated interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,true)}()
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}

func TestForwardGuardReceiptLostAndLegacyRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 legacy:=*j;payload:=*j.Forward;legacy.Forward=&payload;payload.GuardProtocol=false;payload.Guards=nil
 if e=f.ctl.Journal.Save(legacy);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("legacy guard accepted %v",e)}
 if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 d:=firewall.Driver{Runner:f.k}
 if e=d.Detach(ctx,j.Firewall.After.Temporary[0]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("lost confirmed guard accepted %v",e)}
}
func TestForwardStartedGuardAlreadyAttachedResumes(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 // Reproduce successful insertion followed by interruption before receipt.
 if e=(firewall.Driver{Runner:f.k}).AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Complete||!out.Committed{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}
func TestForwardPreparationResumesAbsentStartedOnly(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-N";f.k.crashChain="NX6FB"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="forward_prepare"||len(j.Stages)!=2||j.Stages[0].Status!="created_complete"||j.Stages[1].Status!="started"{t.Fatalf("%+v %v",j,e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 // Even a fully matching chain without creation confirmation is foreign.
 d:=firewall.Driver{Runner:f.k}
 if e=d.Stage(ctx,j.Firewall.After.Final[1]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.ExecuteForward(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("unconfirmed object adopted %v",e)}
 // Fixture restores the absent state. The controller never deletes it.
 if e=d.RemoveDetached(ctx,j.Firewall.After.Final[1]);e!=nil{t.Fatal(e)}
 out,e:=g.ExecuteForward(ctx,f.ctl,p,s,true)
 if e!=nil||!out.Complete||!out.Committed{t.Fatalf("%+v %v",out,e)}
 assertForwardCommit(t,f,want)
}

func TestForwardDoctorReportsGuardReceiptsWithoutWrites(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.ExecuteForward(ctx,f.ctl,p,s,false)}()
 n:=f.k.writes
 rep:=doctor.Read(ctx,f.k,f.gate.Files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:f.gate.Hooks},1300)
 if rep.ApplyEnabled||rep.ChecksPassed||rep.Journal!="forward_guard"||len(rep.JournalGuards)!=2||rep.JournalGuards[0].Recorded!="attached"||rep.JournalGuards[0].Assessment!="exact_attached_order_unverified"||rep.JournalGuards[1].Recorded!="started"||rep.JournalGuards[1].Assessment!="exact_detached"||f.k.writes!=n{t.Fatalf("diagnostic %+v",rep.JournalGuards)}
}
