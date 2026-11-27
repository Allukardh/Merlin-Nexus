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
