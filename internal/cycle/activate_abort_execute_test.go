package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestInitialAbortExecutionMatrix(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{
  for _,phase:=range []string{"activate_rules","activate_attach","activate_verify"}{
   f,files,g,p,prior,_:=initialAbortFixture(t,idle,phase)
   f.k.nativeBase["192.0.2.99"]="wgc3"
   runner:=&retirementProofRunner{k:f.k};g.Runner=runner
   i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_initial_abort_start"||i.PendingPhase!=phase{t.Fatal(i,e)}
   out,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false)
   if e!=nil||!out.Complete{t.Fatal(idle,phase,out,e)}
   assertCancelled(t,f,prior)
   if files.raw!=expandedZero||!reflect.DeepEqual(f.k.nativeBase,map[string]string{"192.0.2.99":"wgc3"}){t.Fatal("native policy changed")}
   for _,c:=range runner.calls{if strings.HasPrefix(c,"ping"){t.Fatal("packet probe",c)}}
   i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="enter_idle"{t.Fatal(i,e)}
   n:=f.k.writes
   v,e:=g.EnterIdle(ctx,f.ctl,p);if e!=nil||v.State==nil||!v.State.Idle||f.k.writes!=n{t.Fatal(v,e)}
   files.raw=firstHost+secondHost
   f.k.nativeBase["192.0.2.10"]="wgc1";f.k.nativeBase["192.0.2.11"]="wgc2"
   sample:=intentSample(t,f,p,f.k.now+300)
   i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_activation"{t.Fatal(i,e)}
   a,e:=g.ActivateObserved(ctx,f.ctl,p,sample,false,i);if e!=nil||!a.Complete||!a.Committed{t.Fatal(a,e)}
   st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||st.Idle||len(st.Kernel.Assignments)!=2{t.Fatal(st,e)}
  }
 }
}
func TestInitialAbortAfterActualBootstrapOrActivationFailure(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{
  f,files,g,p:=cleanBootstrapFixture(t)
  var prior *runtime.Record
  now:=int64(1000)
  if idle{var v runtime.Record;f,files,g,p,v=activationFixture(t);prior=&v;now=1900}
  s:=intentSample(t,f,p,now)
  i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  f.k.fail6=true
  var out control.ForwardResult
  if idle{out,e=g.ActivateObserved(ctx,f.ctl,p,s,false,i)}else{out,e=g.Bootstrap(ctx,f.ctl,p,s,false,i)}
  if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
  f.k.fail6=false
  files.raw=expandedZero;delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.11");f.k.now=now+10
  i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingPhase!="activate_rules"||i.Proposal.Action!="recover_initial_abort_start"{t.Fatal(i,e)}
  if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);e!=nil||!v.Complete{t.Fatal(v,e)}
  assertCancelled(t,f,prior)
 }
}
func TestInitialAbortSecondHostFailureBeforeAndAfterCutover(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior,original:=initialAbortFixture(t,false,"activate_verify")
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 f.k.nativeReturnWrong6=true
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||!reflect.DeepEqual(*j,original){t.Fatal(j,e)}
 f.k.nativeReturnWrong6=false
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 r.onRoute=func(args []string)(string,bool){
  if len(f.k.rules["-6"])==0&&args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true};return "",false
 }
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||!f.k.guarded(){t.Fatal(v,e)}
 j,x:=expandedPending(t,f,"activate_abort_verify")
 if len(f.k.rules["-6"])!=0||len(j.InitialAbort.Released)!=0{t.Fatal("premature guard release",j)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingDigest!=x||i.Proposal.Action!="recover_initial_abort"{t.Fatal(i,e)}
 n=f.k.writes
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 r.onRoute=nil
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete{t.Fatal(v,e)}
 assertCancelled(t,f,prior)
}
func TestInitialAbortRepeatedInterruptions(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior,_:=initialAbortFixture(t,true,"activate_verify")
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 crash:=func(resume bool,bin,op,chain,jump string){
  t.Helper()
  f.k.crashBinary=bin;f.k.crashOperation=op;f.k.crashChain=chain;f.k.crashJump=jump
  defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption",bin,op,chain,jump)}}()
  _,_=g.AbortInitialObserved(ctx,f.ctl,p,i,resume)
 }
 crash(false,"iptables","-D","FORWARD","NX4FA")
 j,_:=expandedPending(t,f,"activate_abort_detach")
 if len(j.InitialAbort.Detached)!=1||j.InitialAbort.Detached[0].Status!="started"||!f.k.guarded(){t.Fatal(j)}
 n:=f.k.writes
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected rule interruption")}}();_,_=g.AbortInitialObserved(ctx,f.ctl,p,i,true)}()
 j,_=expandedPending(t,f,"activate_abort_rules")
 if !f.k.guarded()||len(j.InitialAbort.Detached)!=3{t.Fatal(j)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 d:=firewall.Driver{Runner:f.k}
 if e=d.Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 if e=d.AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 crash(true,"ip6tables","-D","FORWARD","NX6TX")
 j,_=expandedPending(t,f,"activate_abort_release")
 if len(j.InitialAbort.Released)!=2||j.InitialAbort.Released[0].Status!="released"||j.InitialAbort.Released[1].Status!="started"{t.Fatal(j)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n=f.k.writes;f.k.nativeReturnWrong6=true
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 f.k.nativeReturnWrong6=false
 crash(true,"iptables","-X","NX4FA","")
 j,_=expandedPending(t,f,"activate_abort_cleanup")
 if len(j.InitialAbort.Removed)!=1||j.InitialAbort.Removed[0].Status!="started"{t.Fatal(j)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n=f.k.writes;files.raw=expandedZero+"<0>Other>192.0.2.99>>WGC3"
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 files.raw=expandedZero
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete{t.Fatal(v,e)}
 assertCancelled(t,f,prior)
}

type abortMutationRunner struct{
 k *fullKernel
 after func(string,[]string)
}
func(r *abortMutationRunner)Run(ctx context.Context,cmd string,args ...string)(string,error){
 v,e:=r.k.Run(ctx,cmd,args...)
 if e==nil&&r.after!=nil{r.after(cmd,args)}
 return v,e
}

func TestInitialAbortReauditsEveryRuleDeletion(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior,_:=initialAbortFixture(t,false,"activate_verify")
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){
  if cmd!="ip"||len(args)<3||args[0]!="-6"||args[1]!="rule"||args[2]!="del"{return}
  r.after=nil
  tab:=f.k.tables["ip6tables/filter"]
  tab.chains[tab.parent]=tab.chains[tab.parent][1:]
 }
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||len(f.k.rules["-6"])!=1{t.Fatal(v,e)}
 j,_:=expandedPending(t,f,"activate_abort_rules")
 n:=f.k.writes
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 if e=(firewall.Driver{Runner:f.k}).AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete{t.Fatal(v,e)}
 assertCancelled(t,f,prior)
}

func TestInitialAbortStopsCleanupOnNativeChange(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior,original:=initialAbortFixture(t,true,"activate_verify")
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){
  if cmd!="iptables"||len(args)<4||args[2]!="-D"||args[3]!="NX4FA"{return}
  r.after=nil
  files.raw=expandedZero+"<0>Other>192.0.2.99>>WGC3"
 }
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,false);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete{t.Fatal(v,e)}
 j,_:=expandedPending(t,f,"activate_abort_cleanup")
 if len(j.InitialAbort.Removed)!=1||j.InitialAbort.Removed[0].Status!="started"{t.Fatal(j)}
 rows:=f.k.tables["iptables/filter"].chains["NX4FA"]
 if len(rows)!=len(original.Firewall.After.Final[0].Rules)-1{t.Fatal("cleanup continued after changed native intent")}
 n:=f.k.writes
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);!errors.Is(e,control.ErrRecoveryRequired)||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 files.raw=expandedZero
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete{t.Fatal(v,e)}
 assertCancelled(t,f,prior)
}

func TestInitialAbortObservedIdentityAndSpecialistIsolation(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior,original:=initialAbortFixture(t,true,"activate_rules")
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 for _,mutate:=range []func(*LifecycleInspection){
  func(v *LifecycleInspection){v.Proposal.Action="blocked"},
  func(v *LifecycleInspection){v.PendingDigest="wrong"},
  func(v *LifecycleInspection){v.PendingPhase="activate_attach"},
  func(v *LifecycleInspection){v.BootID="wrong"},
  func(v *LifecycleInspection){v.CommittedDigest="wrong"},
  func(v *LifecycleInspection){v.CommittedIntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.IntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.LAN.Interface="wrong"},
 }{
  bad:=i;mutate(&bad)
  if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,bad,false);e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||!reflect.DeepEqual(*j,original){t.Fatal(j,e)}
 }
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e==nil||v.Complete||f.k.writes!=n{t.Fatal("resume consumed original",v,e)}
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.AbortInitialObserved(ctx,f.ctl,p,i,false)}()
 j,x:=expandedPending(t,f,"activate_abort_rules")
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.PendingDigest!=x||i.Proposal.Action!="recover_initial_abort"{t.Fatal(i,e)}
 n=f.k.writes
 if _,e=g.AbortInitialObserved(ctx,f.ctl,p,i,false);e==nil||f.k.writes!=n{t.Fatal("start consumed pending",e)}
 if _,e=g.CancelInitial(ctx,f.ctl,p,i);e==nil||f.k.writes!=n{t.Fatal("cancel consumed pending",e)}
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("retirement consumed abort",e)}
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("generic recovery consumed abort",e)}
 if k,e:=f.ctl.Journal.Load();e!=nil||k==nil||!reflect.DeepEqual(*k,j){t.Fatal(k,e)}
 bad:=i;bad.CommittedDigest="wrong"
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,bad,true);e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
 if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete{t.Fatal(v,e)}
 assertCancelled(t,f,prior)
}

func TestInitialAbortInterruptionAfterSuccessfulOperationBeforeReceipt(t *testing.T){
 ctx:=context.Background()
 for _,tc:=range []struct{phase,cmd,op,chain,jump string}{
  {"activate_abort_detach","iptables","-D","FORWARD","NX4FA"},
  {"activate_abort_release","iptables","-D","FORWARD","NX4TX"},
  {"activate_abort_cleanup","iptables","-X","NX4FA",""},
 }{t.Run(tc.phase,func(t *testing.T){
  f,_,g,p,prior,_:=initialAbortFixture(t,false,"activate_verify")
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  matches:=func(cmd string,args []string)bool{
   if cmd!=tc.cmd||len(args)<4||args[2]!=tc.op||args[3]!=tc.chain{return false}
   return tc.jump==""||len(args)==6&&args[4]=="-j"&&args[5]==tc.jump
  }
  writes:=0
  r.after=func(cmd string,args []string){if matches(cmd,args){writes++;panic("after successful operation")}}
  i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  func(){defer func(){if recover()!="after successful operation"{t.Fatal("expected post-write interruption")}}();_,_=g.AbortInitialObserved(ctx,f.ctl,p,i,false)}()
  j,_:=expandedPending(t,f,tc.phase)
  var receipts []control.StageEvidence
  name:=tc.jump;if name==""{name=tc.chain}
  switch tc.phase{
  case "activate_abort_detach":receipts=j.InitialAbort.Detached
  case "activate_abort_release":receipts=j.InitialAbort.Released
  case "activate_abort_cleanup":receipts=j.InitialAbort.Removed
  }
  if len(receipts)!=1||receipts[0].Status!="started"||receipts[0].Name!=name{t.Fatal(j)}
  stage,e:=control.InspectPendingInitialAbortStage(ctx,f.k,j);if e!=nil{t.Fatal(e)}
  obs:=stage.Chains[name]
  if obs.Attached||tc.phase=="activate_abort_cleanup"&&obs.Exists{t.Fatal(obs)}
  r.after=func(cmd string,args []string){if matches(cmd,args){writes++}}
  i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  if v,e:=g.AbortInitialObserved(ctx,f.ctl,p,i,true);e!=nil||!v.Complete||writes!=1{t.Fatal(v,e,writes)}
  assertCancelled(t,f,prior)
 })}
}
