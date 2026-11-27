package cycle

import(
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

func cancelFixture(t *testing.T,idle bool,n int)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,*runtime.Record,control.Record){
 t.Helper()
 ctx:=context.Background()
 var f recoveryFixture
 var files *changingFiles
 var g IntentGate
 var p config.AdaptiveProfile
 var before *runtime.Record
 var r control.Record
 var e error
 if idle{
  var a runtime.Record
  f,files,g,p,a=activationFixture(t);before=&a
  r,e=g.InspectActivation(ctx,p,intentSample(t,f,p,1900))
 }else{
  f,files,g,p=cleanBootstrapFixture(t)
  s:=intentSample(t,f,p,1000)
  i,err:=g.InspectLifecycle(ctx,f.ctl,p);if err!=nil{t.Fatal(err)}
  r,e=g.InspectBootstrap(ctx,p,s,&i)
 }
 if e!=nil{t.Fatal(e)}
 all:=append(append([]firewall.Chain{},r.Firewall.After.Final...),r.Firewall.After.Temporary...)
 d:=firewall.Driver{Runner:f.k}
 for _,v:=range all[:n]{
  // Construct the exact durable stage history from the real driver.
  r.Stages=append(r.Stages,control.StageEvidence{Name:v.Name,Status:"started"})
  if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
  ok,e:=d.StageTracked(ctx,v);if e!=nil||!ok{t.Fatal(ok,e)}
  r.Stages[len(r.Stages)-1].Status="created_complete"
  if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 }
 if n<len(all){r.Stages=append(r.Stages,control.StageEvidence{Name:all[n].Name,Status:"started"})}
 if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 return f,files,g,p,before,r
}

func assertCancelled(t *testing.T,f recoveryFixture,before *runtime.Record){
 t.Helper()
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("pending journal",j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,before){t.Fatal("prior state changed",st,e)}
 if len(f.k.rules["-4"])+len(f.k.rules["-6"])!=0{t.Fatal("reserved rule writes")}
 for _,v:=range f.k.tables{
  if len(v.chains)!=2||!reflect.DeepEqual(v.chains[v.parent],[][]string{{"-j","NATIVE"}}){t.Fatal("native chain changed",v.chains)}
 }
}

func TestCancelInitialConfirmedDetachedOnly(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{
  for _,n:=range []int{0,1,5}{
   f,files,g,p,before,r:=cancelFixture(t,idle,n)
   raw:=files.raw
   i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingDigest==""{t.Fatal(i,e)}
   out,e:=g.CancelInitial(ctx,f.ctl,p,i)
   if e!=nil||!out.Complete||len(out.Removed)!=n{t.Fatalf("idle=%v n=%d %+v %v",idle,n,out,e)}
   assertCancelled(t,f,before)
   if raw!=files.raw||f.k.nativeBase["192.0.2.10"]!="wgc1"||f.k.nativeBase["192.0.2.11"]!="wgc2"{t.Fatal("native selection changed")}
   // Cancellation does not enter idle or acknowledge the selected intent.
   after,e:=g.InspectLifecycle(ctx,f.ctl,p)
   want:="plan_bootstrap";if idle{want="plan_activation"}
   if e!=nil||after.Proposal.Action!=want{t.Fatal(after,e)}
   if len(r.Stages)<n{t.Fatal("fixture stage count")}
  }
 }
}

func TestCancelInitialInterruptedDeletionAndExplicitResume(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,before,_:=cancelFixture(t,false,5)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 // Crash at chain deletion, after every rule has been removed.
 f.k.crashBinary="iptables";f.k.crashOperation="-X";f.k.crashChain="NX4FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.CancelInitial(ctx,f.ctl,p,i)}()
 j,e:=f.ctl.Journal.Load()
 if e!=nil||j==nil||j.Phase!="activate_cancel"||len(j.Cancellation)!=1||j.Cancellation[0].Status!="started"{t.Fatal(j,e)}
 n:=f.k.writes
 if _,e=g.CancelInitial(ctx,f.ctl,p,i);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("stale observation accepted",e)}
 // Simulate deletion success before its completion receipt.
 delete(f.k.tables["iptables/filter"].chains,"NX4FA")
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="blocked"||i.PendingPhase!="activate_cancel"{t.Fatal(i,e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="NX6FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected second interruption")}}();_,_=g.CancelInitial(ctx,f.ctl,p,i)}()
 j,e=f.ctl.Journal.Load()
 if e!=nil||j==nil||len(j.Cancellation)!=2||j.Cancellation[0].Status!="removed"||j.Cancellation[1].Status!="started"{t.Fatal(j,e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n=f.k.writes
 // A removed name reappearing cannot be deleted by this transaction.
 f.k.tables["iptables/filter"].chains["NX4FA"]=nil
 if _,e=g.CancelInitial(ctx,f.ctl,p,i);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("recreated chain accepted",e)}
 delete(f.k.tables["iptables/filter"].chains,"NX4FA")
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 out,e:=g.CancelInitial(ctx,f.ctl,p,i)
 if e!=nil||!out.Complete||len(out.Removed)!=5{t.Fatal(out,e)}
 assertCancelled(t,f,before)
}

func TestCancelInitialRefusesAmbiguityAndNativeDrift(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,_,r:=cancelFixture(t,false,1)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 refuse:=func(label string,v LifecycleInspection){t.Helper();if _,e:=g.CancelInitial(ctx,f.ctl,p,v);e==nil||f.k.writes!=n{t.Fatalf("%s accepted: %v",label,e)}}
 bad:=i;bad.PendingDigest="";refuse("missing fingerprint",bad)
 bad=i;bad.LAN.Interface="wrong";refuse("changed LAN",bad)
 bad=i;bad.BootID="different";refuse("changed boot",bad)
 bad=i;bad.CommittedDigest="wrong";refuse("changed prior",bad)
 raw:=files.raw;files.raw+="<0>Other>192.0.2.99>>WGC1";refuse("changed native intent",i);files.raw=raw
 table:=f.k.tables["iptables/filter"];rows:=table.chains["NX4FA"]
 delete(table.chains,"NX4FA");refuse("missing confirmed",i);table.chains["NX4FA"]=rows
 table.chains["FORWARD"]=append([][]string{{"-j","NX4FA"}},table.chains["FORWARD"]...)
 refuse("attached",i);table.chains["FORWARD"]=table.chains["FORWARD"][1:]
 f.k.tables["ip6tables/filter"].chains["NX6FA"]=r.Firewall.After.Final[1].Rules
 refuse("unconfirmed matching",i);delete(f.k.tables["ip6tables/filter"].chains,"NX6FA")
 f.k.rules["-6"][12103]=[]string{"from","all","fwmark","0x30000/0xf0000","lookup","wgc3"}
 refuse("reserved rule",i);delete(f.k.rules["-6"],12103)
 r.Stages[1].Status="uncertain";if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)};refuse("uncertain creation",i)
}

func TestCancellationReceiptsRejectInvalidHistory(t *testing.T){
 f,_,_,_,_,r:=cancelFixture(t,false,1)
 r.Cancellation=[]control.StageEvidence{{Name:r.Stages[0].Name,Status:"started"}}
 if r.Validate()==nil{t.Fatal("receipt outside cancel phase")}
 r.Phase="activate_cancel";if e:=r.Validate();e!=nil{t.Fatal(e)}
 r.Cancellation[0].Name="NX6FA";if r.Validate()==nil{t.Fatal("wrong order")}
 r.Cancellation[0].Name=r.Stages[0].Name
 r.Cancellation=append(r.Cancellation,control.StageEvidence{Name:r.Stages[1].Name,Status:"removed"})
 if r.Validate()==nil{t.Fatal("unconfirmed deletion accepted")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||j.Phase!="activate_prepare"{t.Fatal(j,e)}
}

func TestCancelInitialGuardedRefusal(t *testing.T){
 ctx:=context.Background()
 f,_,g,p:=cleanBootstrapFixture(t)
 s:=intentSample(t,f,p,1000)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 f.k.fail6=true
 if _,e=g.Bootstrap(ctx,f.ctl,p,s,false,i);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingPhase!="activate_rules"{t.Fatal(i,e)}
 n:=f.k.writes
 if _,e=g.CancelInitial(ctx,f.ctl,p,i);e==nil||f.k.writes!=n||!f.k.guarded(){t.Fatal("guarded cancellation accepted",e)}
 if _,e=f.ctl.CancelInitial(ctx,g.Runner,initialCancellationGate{g:g,p:p,expected:i},i.PendingDigest);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n||!f.k.guarded(){t.Fatal("guarded low-level cancellation accepted",e)}
}

func TestCancelInitialResumeExactPartialPrefix(t *testing.T){
 ctx:=context.Background();f,_,g,p,before,_:=cancelFixture(t,true,1)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 f.k.crashBinary="iptables";f.k.crashOperation="-X";f.k.crashChain="NX4FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.CancelInitial(ctx,f.ctl,p,i)}()
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingPhase!="activate_cancel"{t.Fatal(i,e)}
 out,e:=g.CancelInitial(ctx,f.ctl,p,i)
 if e!=nil||!out.Complete||len(out.Removed)!=1{t.Fatal(out,e)}
 assertCancelled(t,f,before)
}

func TestDoctorCancellationEvidenceReadOnly(t *testing.T){
 ctx:=context.Background();f,_,g,p,_,_:=cancelFixture(t,false,1)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 f.k.crashBinary="iptables";f.k.crashOperation="-X";f.k.crashChain="NX4FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.CancelInitial(ctx,f.ctl,p,i)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
 digest,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 r:=doctor.Read(ctx,f.k,g.Files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:g.Hooks},f.k.now)
 if r.Journal!="activate_cancel"||r.JournalFingerprint!=digest||!reflect.DeepEqual(r.CancellationReceipts,j.Cancellation)||r.ChecksPassed||r.ApplyEnabled||f.k.writes!=n{t.Fatal(r)}
 after,e:=f.ctl.Journal.Load();if e!=nil||!reflect.DeepEqual(j,after){t.Fatal("doctor changed journal",e)}
}
