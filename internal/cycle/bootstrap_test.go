package cycle

import(
 "context"
 "encoding/json"
 "os"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func cleanBootstrapFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile){
 t.Helper()
 f:=newRecoveryFixture(t)
 files:=&changingFiles{raw:firstHost+secondHost};f.gate.Files=files
 f.k.nativeBase=map[string]string{"192.0.2.10":"wgc1","192.0.2.11":"wgc2"}
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 g:=IntentGate{MetadataGate:MetadataGate{Runner:f.k,Files:files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock},Target4:"1.1.1.1",Target6:"2606:4700:4700::1111"}
 return f,files,g,p
}
func TestControlledBootstrapAbsentRecordAndResume(t *testing.T){
 ctx:=context.Background();f,_,g,p:=cleanBootstrapFixture(t)
 s:=intentSample(t,f,p,1000)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_bootstrap"||i.CommittedDigest!=""{t.Fatal(i,e)}
 n:=f.k.writes
 r,e:=g.InspectBootstrap(ctx,p,s,&i);if e!=nil{t.Fatal(e)}
 want,e:=DecodeBootstrap(r);if e!=nil||!r.Identity.BeforeAbsent||r.Identity.BeforeDigest!=""||string(r.Activation.Before)!="null"||r.Transition.PreviousIntentFingerprint!=""||f.k.writes!=n{t.Fatal(r,e)}
 if _,_,e=DecodeActivation(r);e==nil{t.Fatal("bootstrap decoded as idle activation")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 f.k.fail6=true
 out,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||st!=nil{t.Fatal("fabricated prior",st,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="activate_rules"{t.Fatal(j,e)}
 target,e:=DecodeBootstrap(*j);if e!=nil||!reflect.DeepEqual(target,want){t.Fatal(e)}
 n=f.k.writes
 if _,e=g.Activate(ctx,f.ctl,p,s,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("idle recovery accepted bootstrap",e)}
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("intent recovery accepted bootstrap",e)}
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary recovery accepted bootstrap",e)}
 s=intentSample(t,f,p,1010)
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_bootstrap"{t.Fatal(i,e)}
 if i.PendingDigest==""{t.Fatal("missing observed journal fingerprint")}
 // A valid replacement with the same phase and immutable target must not
 // be silently substituted for the exact observed journal.
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
 j.UpdatedUnix++
 data,e:=json.Marshal(j);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(f.ctl.Journal.Path,data,0600);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,true,i);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed journal accepted",e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_bootstrap"{t.Fatal(i,e)}
 bad:=i;bad.LAN.Interface="wrong"
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,true,bad);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed recovery LAN accepted",e)}
 bad=i;bad.PendingDigest=""
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,true,bad);e==nil||f.k.writes!=n{t.Fatal("unbound recovery accepted",e)}
 out,e=g.Bootstrap(ctx,f.ctl,p,s,true,i);if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertForwardCommit(t,f,want)
}
func TestControlledBootstrapRefusesExistingIdleAndForeignObjects(t *testing.T){
 ctx:=context.Background();f,_,g,p:=cleanBootstrapFixture(t)
 s:=intentSample(t,f,p,1000);i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 f.k.tables["iptables/filter"].chains["NX4FA"]=nil
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,false,i);e==nil||f.k.writes!=n{t.Fatal("foreign chain adopted",e)}
 delete(f.k.tables["iptables/filter"].chains,"NX4FA")
 delete(f.k.nativeBase,"192.0.2.11")
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,false,i);e==nil||f.k.writes!=n{t.Fatal("missing native rule accepted",e)}
 f.k.nativeBase["192.0.2.11"]="wgc2"
 r,e:=g.InspectBootstrap(ctx,p,s,&i);if e!=nil{t.Fatal(e)}
 b,e:=DecodeBootstrap(r);if e!=nil{t.Fatal(e)}
 bad:=r;payload:=*r.Activation;bad.Activation=&payload;payload.Before=[]byte("{}")
 if bad.Validate()==nil{t.Fatal("fake prior accepted")}
 idle:=runtime.Record{Schema:runtime.Schema,BootID:b.BootID,IntentFingerprint:b.IntentFingerprint,CommittedUnix:990,Profile:b.Profile,ProfileFingerprint:b.ProfileFingerprint,LAN:b.LAN,Idle:true}
 if e=f.store.Save(idle,integrationBoot);e!=nil{t.Fatal(e)}
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,false,i);e==nil||f.k.writes!=n{t.Fatal("existing idle adopted",e)}
}

func TestControlledBootstrapPersistBoundaryAndGuardRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p:=cleanBootstrapFixture(t)
 s:=intentSample(t,f,p,1000);i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 bad:=i;bad.LAN.Interface="wrong";n:=f.k.writes
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,false,bad);e==nil||f.k.writes!=n{t.Fatal("changed LAN accepted",e)}
 f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Bootstrap(ctx,f.ctl,p,s,false,i)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="activate_release"{t.Fatal(j,e)}
 want,e:=DecodeBootstrap(*j);if e!=nil{t.Fatal(e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,want){t.Fatal("active commit missing",e)}
 j.Phase="activate_persist";if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 s=intentSample(t,f,p,1010);i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_bootstrap"{t.Fatal(i,e)}
 out,e:=g.Bootstrap(ctx,f.ctl,p,s,true,i);if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertForwardCommit(t,f,want)
}
