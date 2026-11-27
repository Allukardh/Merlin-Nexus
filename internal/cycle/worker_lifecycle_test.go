package cycle_test

import(
 "context"
 "errors"
 "testing"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/orchestrator"
 "github.com/Allukardh/Merlin-Nexus/internal/schedule"
)
func TestWorkerControlledBootstrapRecovery(t *testing.T){
 ctx:=context.Background();f:=cycle.NewCleanWorkerFixture(t);w,probes:=worker(t,f)
 f.Advance(1000);enqueue(t,w,f,schedule.Startup);before:=mailbox(t,w,f);f.FailIPv6()
 v,e:=w.RunOnce(ctx);if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="plan_bootstrap"||v.CadenceRecorded||f.HasState()||*probes!=1{t.Fatal(v,e)}
 j:=f.Journal();if j==nil||!j.Identity.BeforeAbsent||!f.Guarded(){t.Fatal("bootstrap evidence absent")}
 want,e:=cycle.DecodeBootstrap(*j);if e!=nil{t.Fatal(e)}
 f.Advance(1010);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_bootstrap"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=2||!reflect.DeepEqual(want,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(1020);v,e=w.RunOnce(ctx)
 if e!=nil||!v.CadenceRecorded||mailbox(t,w,f).Pending.Reasons!=0||f.Journal()!=nil{t.Fatal(v,e)}
}
func TestWorkerRetirementIdleAndReselection(t *testing.T){
 ctx:=context.Background();f:=cycle.NewRetirementWorkerFixture(t);w,probes:=worker(t,f)
 f.Advance(1600);enqueue(t,w,f,schedule.Director)
 v,e:=w.RunOnce(ctx);if e!=nil||v.Action!="plan_retirement"||!v.CadenceRecorded||*probes!=0||!f.State().Idle{t.Fatal(v,e)}
 idle:=f.State();n:=f.Writes()
 f.Advance(1660);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||f.Writes()!=n||!reflect.DeepEqual(idle,f.State()){t.Fatal(v,e)}
 f.Advance(1900);f.SelectBoth();enqueue(t,w,f,schedule.Director)
 v,e=w.RunOnce(ctx);if e!=nil||v.Action!="plan_activation"||!v.CadenceRecorded||*probes!=1{t.Fatal(v,e)}
 st:=f.State();if st.Idle||len(st.Kernel.Assignments)!=2||st.Preferred["192.0.2.10"]!="wgc1"||st.Preferred["192.0.2.11"]!="wgc2"||f.Journal()!=nil||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal("reselection incomplete")}
}

func TestWorkerEventArrivingDuringRealAdapterSample(t *testing.T){
 ctx:=context.Background();f:=cycle.NewCleanWorkerFixture(t);w,_:=worker(t,f)
 f.Advance(1000);enqueue(t,w,f,schedule.Startup)
 boot,_:=f.Boot()
 a:=orchestrator.Adapter{Gate:f.Gate,Controller:f.Controller,Profile:f.Profile,Sample:func(context.Context)(health.Sample,error){
  if _,e:=w.Mailbox.Enqueue(boot,schedule.Tunnel,f.Now());e!=nil{t.Fatal(e)}
  return f.Sample(),nil
 }}
 w.Dispatch=a.Dispatch;w.Inspect=a.Inspect
 v,e:=w.RunOnce(ctx);if e!=nil||!v.CadenceRecorded||!f.HasState(){t.Fatal(v,e)}
 m:=mailbox(t,w,f);if m.Pending.Generation!=2||m.Pending.Reasons!=schedule.Startup|schedule.Tunnel{t.Fatal("event lost",m)}
}

func TestWorkerDoesNotCancelOrAcknowledgeExplicitPendingCancellation(t *testing.T){
 ctx:=context.Background();f:=cycle.NewCancellationWorkerFixture(t);w,probes:=worker(t,f)
 f.Advance(1010);enqueue(t,w,f,schedule.Startup);before:=mailbox(t,w,f);n:=f.Writes()
 v,e:=w.RunOnce(ctx)
 if e!=nil||v.Status!="blocked"||v.Action!="blocked"||v.CadenceRecorded||*probes!=0||f.Writes()!=n||mailbox(t,w,f)!=before||f.Journal()==nil||f.HasState(){t.Fatal(v,e)}
 i,e:=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile);if e!=nil{t.Fatal(e)}
 out,e:=f.Gate.CancelInitial(ctx,f.Controller,f.Profile,i)
 if e!=nil||!out.Complete||f.Journal()!=nil||f.HasState()||mailbox(t,w,f)!=before{t.Fatal(out,e)}
 // An explicit cancellation is not a pause: current native selection
 // remains, and a later worker may start a newly verified bootstrap.
 f.Advance(1020);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="plan_bootstrap"||!v.CadenceRecorded||*probes!=1||!f.HasState()||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerObservedRetirementRecoveryRetainsEvent(t *testing.T){
 ctx:=context.Background();f:=cycle.NewRetirementWorkerFixture(t);w,probes:=worker(t,f)
 f.Advance(1600);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);prior:=f.State()
 f.NativeReturnMismatch(true)
 v,e:=w.RunOnce(ctx)
 if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="plan_retirement"||v.CadenceRecorded||*probes!=0||!f.Guarded()||!reflect.DeepEqual(prior,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 j:=f.Journal();if j==nil||j.Phase!="retire_verify"{t.Fatal(j)}
 _,want,e:=cycle.DecodeRetirement(*j);if e!=nil{t.Fatal(e)}
 f.NativeReturnMismatch(false);f.Advance(1610)
 v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_retirement"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.Journal()!=nil||!reflect.DeepEqual(want,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(1620);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerObservedRepairRecoveryRetainsEvent(t *testing.T){
 ctx:=context.Background();f:=cycle.NewWorkerFixture(t,false);w,probes:=worker(t,f)
 f.Advance(1300);enqueue(t,w,f,schedule.Firewall);before:=mailbox(t,w,f);prior:=f.State()
 f.Rebuild();f.InterruptNextRule6()
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=w.RunOnce(ctx)}()
 j:=f.Journal()
 if j==nil||j.Phase!="repair_rules"||!f.Guarded()||*probes!=0||mailbox(t,w,f)!=before{t.Fatal(j)}
 f.Advance(1310);v,e:=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_repair"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.Journal()!=nil||!reflect.DeepEqual(prior,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(1320);v,e=w.RunOnce(ctx)
 if e!=nil||!v.CadenceRecorded||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerObservedIntentRecoveryRetainsEvent(t *testing.T){
 ctx:=context.Background();f:=cycle.NewWorkerFixture(t,false);w,probes:=worker(t,f)
 f.Advance(1300);f.AddSecond();enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);prior:=f.State()
 f.InterruptNextRule6()
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=w.RunOnce(ctx)}()
 j:=f.Journal();if j==nil||j.Phase!="ipv6"||!f.Guarded()||*probes!=1||mailbox(t,w,f)!=before{t.Fatal(j)}
 f.Advance(1310);v,e:=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_intent"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=1||f.Journal()!=nil||!reflect.DeepEqual(prior,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(1320);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="plan_intent"||!v.CadenceRecorded||*probes!=2||mailbox(t,w,f).Pending.Reasons!=0||len(f.State().Kernel.Assignments)!=2{t.Fatal(v,e)}
}

func TestWorkerExpandedRetirementRecoveryIdleAndReselection(t *testing.T){
 ctx:=context.Background()
 for _,mode:=range []string{"native","mixed","overlay"}{t.Run(mode,func(t *testing.T){
  f:=cycle.NewExpandedRetirementWorkerFixture(t,mode);f.FailExpandedNativeReturnAfterCutover()
  w,probes:=worker(t,f)
  f.Advance(1900);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);prior:=f.State()
  v,e:=w.RunOnce(ctx)
  if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="plan_expanded_retirement"||v.CadenceRecorded||*probes!=0||!f.Guarded()||!reflect.DeepEqual(prior,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  j:=f.Journal();if j==nil||j.Phase!="retire_verify"{t.Fatal(j)}
  _,want,e:=cycle.DecodeExpandedRetirement(*j);if e!=nil{t.Fatal(e)}
  f.Advance(1910);n:=f.Writes()
  v,e=w.RunOnce(ctx);if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="recover_expanded_retirement"||v.CadenceRecorded||f.Writes()!=n||*probes!=0||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  f.ClearExpandedNativeReturnFailure();f.Advance(1920)
  v,e=w.RunOnce(ctx)
  if e!=nil||v.Action!="recover_expanded_retirement"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.Journal()!=nil||!reflect.DeepEqual(want,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  f.Advance(1930);n=f.Writes();v,e=w.RunOnce(ctx)
  if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||f.Writes()!=n||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
  f.Advance(2200);f.SelectBoth();enqueue(t,w,f,schedule.Director)
  v,e=w.RunOnce(ctx);if e!=nil||v.Action!="plan_activation"||!v.CadenceRecorded||*probes!=1||f.State().Idle||len(f.State().Kernel.Assignments)!=2||f.Journal()!=nil||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
 })}
}
func TestWorkerExpandedRollbackRecoveryRetainsEvent(t *testing.T){
 ctx:=context.Background();f:=cycle.NewExpandedRetirementWorkerFixture(t,"overlay")
 f.FailExpandedNativeReturnAfterCutover();w,probes:=worker(t,f)
 f.Advance(1900);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);prior:=f.State()
 v,e:=w.RunOnce(ctx);if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="plan_expanded_retirement"||v.CadenceRecorded||*probes!=0||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.ClearExpandedNativeReturnFailure();f.NativeReturnMismatch(true);f.BeginExpandedRollbackInterrupted()
 j:=f.Journal();if j==nil||j.Phase!="retire_rollback"||!f.Guarded(){t.Fatal(j)}
 f.Advance(1910);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_expanded_retirement_rollback"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.Journal()!=nil||!reflect.DeepEqual(prior,f.State())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.NativeReturnMismatch(false);f.Advance(1920);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="plan_expanded_retirement"||!v.CadenceRecorded||*probes!=0||!f.State().Idle||f.Journal()!=nil||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerExpandedEventArrivesDuringKernelWork(t *testing.T){
 ctx:=context.Background();f:=cycle.NewExpandedRetirementWorkerFixture(t,"mixed")
 var w orchestrator.Worker
 f.OnExpandedRuleDelete(func(){
  boot,_:=f.Boot()
  if _,e:=w.Mailbox.Enqueue(boot,schedule.Firewall,f.Now());e!=nil{t.Fatal(e)}
 })
 w,probes:=worker(t,f)
 f.Advance(1900);enqueue(t,w,f,schedule.Director)
 v,e:=w.RunOnce(ctx)
 if e!=nil||v.Action!="plan_expanded_retirement"||!v.CadenceRecorded||*probes!=0||!f.State().Idle||f.Journal()!=nil{t.Fatal(v,e)}
 m:=mailbox(t,w,f)
 if m.Pending.Generation!=2||m.Pending.Reasons!=schedule.Director|schedule.Firewall{t.Fatal("new event lost",m)}
 f.Advance(1910);n:=f.Writes();v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||f.Writes()!=n||*probes!=0||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerInitialAbortFailureRecoveryAndReselection(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{t.Run(map[bool]string{false:"bootstrap",true:"idle"}[idle],func(t *testing.T){
  f:=cycle.NewInitialAbortWorkerFixture(t,idle)
  f.FailExpandedNativeReturnAfterCutover()
  w,probes:=worker(t,f)
  var prior interface{}
  if idle{prior=f.State()}
  f.Advance(2000);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f)
  v,e:=w.RunOnce(ctx)
  if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="recover_initial_abort_start"||v.CadenceRecorded||*probes!=0||!f.Guarded()||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  j:=f.Journal();if j==nil||j.Phase!="activate_abort_verify"{t.Fatal(j)}
  if f.HasState()!=idle||idle&&!reflect.DeepEqual(prior,f.State()){t.Fatal("prior changed")}
  n:=f.Writes();f.Advance(2010)
  v,e=w.RunOnce(ctx)
  if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="recover_initial_abort"||v.CadenceRecorded||*probes!=0||f.Writes()!=n||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  f.ClearExpandedNativeReturnFailure();f.Advance(2020)
  v,e=w.RunOnce(ctx)
  if e!=nil||v.Action!="recover_initial_abort"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.Journal()!=nil||f.HasState()!=idle||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  if idle&&!reflect.DeepEqual(prior,f.State()){t.Fatal("idle changed during abort")}
  f.Advance(2030);n=f.Writes()
  v,e=w.RunOnce(ctx)
  if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||!f.State().Idle||f.Writes()!=n||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
  f.Advance(2330);f.SelectBoth();enqueue(t,w,f,schedule.Director)
  v,e=w.RunOnce(ctx)
  if e!=nil||v.Action!="plan_activation"||!v.CadenceRecorded||*probes!=1||f.State().Idle||len(f.State().Kernel.Assignments)!=2||f.Journal()!=nil||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
 })}
}
func TestWorkerActualFailedBootstrapThenZeroIntentAbort(t *testing.T){
 ctx:=context.Background();f:=cycle.NewCleanWorkerFixture(t);w,probes:=worker(t,f)
 f.Advance(1000);enqueue(t,w,f,schedule.Startup);f.FailIPv6()
 v,e:=w.RunOnce(ctx)
 if !errors.Is(e,control.ErrRecoveryRequired)||v.Action!="plan_bootstrap"||v.CadenceRecorded||*probes!=1||f.HasState()||!f.Guarded(){t.Fatal(v,e)}
 f.ClearIPv6Failure();f.SelectZero();f.Advance(1010);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f)
 v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_initial_abort_start"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=1||f.HasState()||f.Journal()!=nil||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(1020);v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=1||!f.State().Idle||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}
func TestWorkerInitialAbortRetainsNewEventDuringDeletion(t *testing.T){
 ctx:=context.Background();f:=cycle.NewInitialAbortWorkerFixture(t,false)
 var w orchestrator.Worker
 f.OnInitialAbortRuleDelete(func(){boot,_:=f.Boot();if _,e:=w.Mailbox.Enqueue(boot,schedule.Firewall,f.Now());e!=nil{t.Fatal(e)}})
 w,probes:=worker(t,f)
 f.Advance(2000);enqueue(t,w,f,schedule.Director)
 v,e:=w.RunOnce(ctx)
 if e!=nil||v.Action!="recover_initial_abort_start"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.HasState()||f.Journal()!=nil{t.Fatal(v,e)}
 m:=mailbox(t,w,f)
 if m.Pending.Generation!=2||m.Pending.Reasons!=schedule.Director|schedule.Firewall{t.Fatal(m)}
 f.Advance(2010);n:=f.Writes();v,e=w.RunOnce(ctx)
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||f.Writes()!=n||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerInitialAbortCancelledContextAndChangedIntent(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 f:=cycle.NewInitialAbortWorkerFixture(t,false)
 f.OnInitialAbortRuleDelete(cancel)
 w,probes:=worker(t,f)
 f.Advance(2000);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f)
 v,e:=w.RunOnce(ctx)
 if !errors.Is(e,context.Canceled)||!errors.Is(e,control.ErrRecoveryRequired)||v.Action!="recover_initial_abort_start"||v.CadenceRecorded||*probes!=0||f.HasState()||!f.Guarded()||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 j:=f.Journal();if j==nil||j.Phase!="activate_abort_rules"{t.Fatal(j)}
 n:=f.Writes()
 f.SelectBoth();f.Advance(2010)
 v,e=w.RunOnce(context.Background())
 if e!=nil||v.Status!="blocked"||v.Action!="blocked"||v.CadenceRecorded||*probes!=0||f.Writes()!=n||!reflect.DeepEqual(j,f.Journal())||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.SelectZero();f.Advance(2020)
 v,e=w.RunOnce(context.Background())
 if e!=nil||v.Action!="recover_initial_abort"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=0||f.HasState()||f.Journal()!=nil||mailbox(t,w,f)!=before{t.Fatal(v,e)}
 f.Advance(2030)
 v,e=w.RunOnce(context.Background())
 if e!=nil||v.Action!="enter_idle"||!v.CadenceRecorded||*probes!=0||!f.State().Idle||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}

func TestWorkerPendingPartialNeverSelectsOrAcknowledgesRecovery(t *testing.T){
 ctx:=context.Background()
 for _,reverse:=range []bool{false,true}{
  name:="forward";if reverse{name="reverse"}
  t.Run(name,func(t *testing.T){
   f:=cycle.NewPartialPendingWorkerFixture(t,reverse)
   w,probes:=worker(t,f)
   f.Advance(1910);enqueue(t,w,f,schedule.Director)
   before:=mailbox(t,w,f);prior:=f.State();journal:=f.Journal();n:=f.Writes()
   inspect,e:=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile)
   if e!=nil||inspect.Proposal.Action!="blocked"||inspect.Partial==nil||!inspect.Partial.StructuralComplete{t.Fatal(inspect,e)}
   want:=[]string{"inspect_forward","inspect_reverse_start"}
   if reverse{want=[]string{"inspect_reverse_resume"}}
   if !reflect.DeepEqual(inspect.Partial.Inspections,want){t.Fatal(inspect)}
   for _,action:=range want{
    out,e:=w.Dispatch(ctx,orchestrator.Work{Inspection:inspect,Action:action})
    if e==nil||out.Complete||out.Reconciled||out.Probed||f.Writes()!=n||*probes!=0{t.Fatal(action,out,e)}
   }
   // Even a modified advisory with a forged action cannot reach a
   // writer through the real adapter.
   forged:=inspect;forged.Proposal.Action="recover_intent"
   out,e:=w.Dispatch(ctx,orchestrator.Work{Inspection:forged,Action:"recover_intent"})
   if e==nil||out.Complete||f.Writes()!=n||*probes!=0{t.Fatal(out,e)}
   for _,now:=range []int64{1910,2220}{
    f.Advance(now)
    v,e:=w.RunOnce(ctx)
    if e!=nil||v.Action!="blocked"||v.Status!="blocked"||v.CadenceRecorded||v.WorkCompleted||v.ApplyEnabled||*probes!=0||f.Writes()!=n||!f.Guarded()||!reflect.DeepEqual(f.State(),prior)||!reflect.DeepEqual(f.Journal(),journal)||mailbox(t,w,f)!=before{t.Fatal(v,e)}
   }
  })
 }
}

func TestWorkerInitialPartialRequiresExplicitEntry(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f:=cycle.NewPartialEntryWorkerFixture(t,overlay)
  w,probes:=worker(t,f)
  enqueue(t,w,f,schedule.Director)
  before:=mailbox(t,w,f);prior:=f.State();n:=f.Writes()
  i,e:=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile)
  if e!=nil||i.Proposal.Action!="plan_partial_removal"||i.Proposal.NeedsSample||i.Proposal.ApplyEnabled{t.Fatal(i,e)}
  out,e:=w.Dispatch(ctx,orchestrator.Work{Inspection:i,Action:i.Proposal.Action})
  if e==nil||out.Complete||out.Probed||f.Writes()!=n||*probes!=0{t.Fatal(out,e)}
  forged:=i;forged.Proposal.Action="plan_intent";forged.Proposal.NeedsSample=true
  out,e=w.Dispatch(ctx,orchestrator.Work{Inspection:forged,Action:"plan_intent",NeedsSample:true})
  if e==nil||out.Complete||f.Writes()!=n||*probes!=0{t.Fatal(out,e)}
  for _,now:=range []int64{1910,2220}{
   f.Advance(now)
   v,e:=w.RunOnce(ctx)
   if e!=nil||v.Action!="plan_partial_removal"||v.Status!="blocked"||v.WorkCompleted||v.CadenceRecorded||v.ApplyEnabled||*probes!=0||f.Writes()!=n||f.Journal()!=nil||!reflect.DeepEqual(f.State(),prior)||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  }
  // A failed specialized proof does not return ownership to the worker.
  f.NativeReturnMismatch(true)
  if v,e:=f.Gate.InspectPartialEntry(ctx,f.Controller,f.Profile,i);e==nil||v.EvidenceComplete{t.Fatal(v,e)}
  v,e:=w.RunOnce(ctx)
  if e!=nil||v.Status!="blocked"||v.Action!="plan_partial_removal"||v.CadenceRecorded||f.Writes()!=n||*probes!=0||mailbox(t,w,f)!=before{t.Fatal(v,e)}
  f.NativeReturnMismatch(false)
  selected,e:=f.Gate.InspectPartialEntry(ctx,f.Controller,f.Profile,i)
  if e!=nil||!selected.EvidenceComplete{t.Fatal(selected,e)}
  done,e:=f.Gate.ExecutePartialEntryObserved(ctx,f.Controller,f.Profile,selected,cycle.ExecutePartialForwardStart)
  if e!=nil||!done.Complete||!done.Committed||f.Journal()!=nil||*probes!=0||mailbox(t,w,f)!=before{t.Fatal(done,e)}
  after,e:=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile)
  if e!=nil||after.Proposal.Action!="plan_cycle"||len(f.State().Kernel.Assignments)!=1{t.Fatal(after,e)}
 }
}

func TestManualPartialContractNeverAcknowledgesWorkerEvents(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"initial","forward","reverse_start","reverse_resume"}{t.Run(kind,func(t *testing.T){
  var f *cycle.WorkerFixture
  selection,operation:=cycle.SelectManualPartialInitial,cycle.ManualPartialForwardStart
  switch kind{
  case "initial":f=cycle.NewPartialEntryWorkerFixture(t,true)
  case "forward":f=cycle.NewPartialPendingWorkerFixture(t,false);selection,operation=cycle.SelectManualPartialForward,cycle.ManualPartialForwardResume
  case "reverse_start":f=cycle.NewPartialPendingWorkerFixture(t,false);selection,operation=cycle.SelectManualPartialReverseStart,cycle.ManualPartialReverseStart
  case "reverse_resume":f=cycle.NewPartialPendingWorkerFixture(t,true);selection,operation=cycle.SelectManualPartialReverseResume,cycle.ManualPartialReverseResume
  }
  w,probes:=worker(t,f)
  f.Advance(1910);enqueue(t,w,f,schedule.Director)
  before:=mailbox(t,w,f);n:=f.Writes();prior:=f.State();journal:=f.Journal()
  life,e:=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile);if e!=nil{t.Fatal(e)}
  obs,e:=f.Gate.InspectManualPartial(ctx,f.Controller,f.Profile,life,selection)
  if e!=nil||len(obs.Evidence)==0||obs.Fingerprint==""||f.Writes()!=n{t.Fatal(obs,e)}
  // A second event is independent of manual work and must survive.
  f.Advance(1920);enqueue(t,w,f,schedule.Tunnel)
  newer:=mailbox(t,w,f)
  if newer.Pending.Generation<=before.Pending.Generation{t.Fatal(newer)}
  for _,action:=range []string{string(selection),string(operation)}{
   v,e:=w.Dispatch(ctx,orchestrator.Work{Inspection:life,Action:action})
   if e==nil||v.Complete||v.Probed||f.Writes()!=n||*probes!=0{t.Fatal(v,e)}
  }
  v,e:=w.RunOnce(ctx)
  if e!=nil||v.Status!="blocked"||v.CadenceRecorded||f.Writes()!=n||*probes!=0||mailbox(t,w,f)!=newer||!reflect.DeepEqual(f.State(),prior)||!reflect.DeepEqual(f.Journal(),journal){t.Fatal(v,e)}
  confirmation:=cycle.ManualPartialConfirmation{Operation:operation,Fingerprint:obs.Fingerprint,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}
  for _,bad:=range []cycle.ManualPartialConfirmation{{}, {Operation:operation,Fingerprint:obs.Fingerprint,AcknowledgeFreshProofRequired:true}, {Operation:operation,Fingerprint:"stale",AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}}{
   refused,e:=f.Gate.ExecuteManualPartial(ctx,f.Controller,f.Profile,bad,obs.Evidence,obs.Fingerprint)
   if e==nil||refused.Complete||f.Writes()!=n||*probes!=0||mailbox(t,w,f)!=newer||!reflect.DeepEqual(f.State(),prior)||!reflect.DeepEqual(f.Journal(),journal){t.Fatal(refused,e)}
  }
  done,e:=f.Gate.ExecuteManualPartial(ctx,f.Controller,f.Profile,confirmation,obs.Evidence,obs.Fingerprint)
  if e!=nil||!done.Complete||f.Journal()!=nil||*probes!=0||mailbox(t,w,f)!=newer{t.Fatal(done,e)}
  if kind=="reverse_start"||kind=="reverse_resume"{
   if done.Reverse==nil||!done.Reverse.Restored||done.Forward!=nil||!reflect.DeepEqual(f.State(),prior){t.Fatal(done)}
   life,e=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile);if e!=nil||life.Proposal.Action!="plan_partial_removal"{t.Fatal(life,e)}
  }else{
   if done.Forward==nil||!done.Forward.Committed||done.Reverse!=nil||len(f.State().Kernel.Assignments)!=1{t.Fatal(done)}
   life,e=f.Gate.InspectLifecycle(ctx,f.Controller,f.Profile);if e!=nil||life.Proposal.Action!="plan_cycle"{t.Fatal(life,e)}
  }
 })}
}
