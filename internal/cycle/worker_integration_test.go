package cycle_test

import(
 "context"
 "errors"
 "path/filepath"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/orchestrator"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/schedule"
)
func worker(t *testing.T,f *cycle.WorkerFixture)(orchestrator.Worker,*int){
 t.Helper()
 root:=filepath.Dir(f.Controller.LockPath)
 probes:=0
 a:=orchestrator.Adapter{Gate:f.Gate,Controller:f.Controller,Profile:f.Profile,Sample:func(context.Context)(health.Sample,error){
  probes++
  // The real adapter must release control lock before sampling.
  l,e:=runlock.Acquire(f.Controller.LockPath);if e!=nil{t.Fatal("sample under control lock",e)};if e=l.Release();e!=nil{t.Fatal(e)}
  return f.Sample(),nil
 }}
 w:=orchestrator.Worker{Mailbox:schedule.MailboxStore{Path:filepath.Join(root,"events.json"),LockPath:filepath.Join(root,"events.lock")},Policy:schedule.DefaultPolicy(),WorkerLock:filepath.Join(root,"worker.lock"),ControlLock:f.Controller.LockPath,BootID:f.Boot,Clock:f.Now,Inspect:a.Inspect,Dispatch:a.Dispatch}
 return w,&probes
}
func enqueue(t *testing.T,w orchestrator.Worker,f *cycle.WorkerFixture,r schedule.Reason){
 t.Helper();boot,_:=f.Boot();if _,e:=w.Mailbox.Enqueue(boot,r,f.Now()-2);e!=nil{t.Fatal(e)}
}
func mailbox(t *testing.T,w orchestrator.Worker,f *cycle.WorkerFixture)schedule.Mailbox{
 t.Helper();boot,_:=f.Boot();m,e:=w.Mailbox.Load(boot,f.Now());if e!=nil{t.Fatal(e)};return m
}
func TestWorkerRealAdapterLightRepairAndIntentRetry(t *testing.T){
 ctx:=context.Background();f:=cycle.NewWorkerFixture(t,false);w,probes:=worker(t,f)
 f.Advance(1300);boot,_:=f.Boot()
 if _,e:=w.Mailbox.Complete(boot,schedule.Completion{Reconciled:true,Probed:true},1290);e!=nil{t.Fatal(e)}
 enqueue(t,w,f,schedule.Firewall)
 prior:=f.State();n:=f.Writes()
 v,e:=w.RunOnce(ctx);if e!=nil||v.Action!="check_active"||!v.CadenceRecorded||*probes!=0||f.Writes()!=n{t.Fatal(v,e)}
 if !reflect.DeepEqual(prior,f.State())||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal("light check changed policy or retained event")}
 f.Advance(1310);f.Rebuild();enqueue(t,w,f,schedule.Firewall)
 v,e=w.RunOnce(ctx);if e!=nil||v.Action!="repair"||!v.CadenceRecorded||*probes!=0||!reflect.DeepEqual(prior,f.State()){t.Fatal(v,e)}
 if f.Journal()!=nil||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal("repair not finalized")}
 f.Advance(1320);f.AddSecond();enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);f.FailIPv6()
 v,e=w.RunOnce(ctx);if e==nil||v.CadenceRecorded||*probes!=1||!reflect.DeepEqual(prior,f.State())||f.Journal()!=nil{t.Fatal(v,e)}
 if mailbox(t,w,f)!=before{t.Fatal("failed intent consumed event")}
 f.Advance(1330)
 v,e=w.RunOnce(ctx);if e!=nil||v.Action!="plan_intent"||!v.CadenceRecorded||*probes!=2{t.Fatal(v,e)}
 st:=f.State();if len(st.Kernel.Assignments)!=2||st.Preferred["192.0.2.11"]!="wgc2"||mailbox(t,w,f).Pending.Reasons!=0||f.Journal()!=nil{t.Fatal("intent did not converge")}
}
func TestWorkerRealAdapterForwardRecoveryPreservesEvent(t *testing.T){
 ctx:=context.Background();f:=cycle.NewWorkerFixture(t,false);w,probes:=worker(t,f)
 f.Advance(1300);f.ChangeFirstBase();enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);prior:=f.State();f.FailIPv6()
 v,e:=w.RunOnce(ctx);if !errors.Is(e,control.ErrRecoveryRequired)||v.CadenceRecorded||*probes!=1||!f.Guarded()||!reflect.DeepEqual(prior,f.State()){t.Fatal(v,e)}
 j:=f.Journal();if j==nil||j.Phase!="forward_rules"||mailbox(t,w,f)!=before{t.Fatal("missing recovery evidence")}
 _,want,e:=cycle.DecodeForward(*j);if e!=nil{t.Fatal(e)}
 f.Advance(1310)
 v,e=w.RunOnce(ctx);if e!=nil||v.Action!="recover_forward"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=2{t.Fatal(v,e)}
 if !reflect.DeepEqual(want,f.State())||f.Journal()!=nil||mailbox(t,w,f)!=before{t.Fatal("recovery consumed event or changed target")}
 f.Advance(1320)
 v,e=w.RunOnce(ctx);if e!=nil||!v.CadenceRecorded||*probes!=3||mailbox(t,w,f).Pending.Reasons!=0{t.Fatal(v,e)}
}
func TestWorkerRealAdapterActivationRecovery(t *testing.T){
 ctx:=context.Background();f:=cycle.NewWorkerFixture(t,true);w,probes:=worker(t,f)
 f.Advance(1900);enqueue(t,w,f,schedule.Director);before:=mailbox(t,w,f);idle:=f.State();f.FailIPv6()
 v,e:=w.RunOnce(ctx);if !errors.Is(e,control.ErrRecoveryRequired)||v.CadenceRecorded||*probes!=1||!idle.Idle||!reflect.DeepEqual(idle,f.State()){t.Fatal(v,e)}
 j:=f.Journal();if j==nil||j.Phase!="activate_rules"||!f.Guarded(){t.Fatal("activation journal or guards missing")}
 _,want,e:=cycle.DecodeActivation(*j);if e!=nil{t.Fatal(e)}
 f.Advance(1910)
 v,e=w.RunOnce(ctx);if e!=nil||v.Action!="recover_activation"||v.Status!="recovered_recheck_required"||v.CadenceRecorded||*probes!=2{t.Fatal(v,e)}
 if !reflect.DeepEqual(want,f.State())||mailbox(t,w,f)!=before||f.Journal()!=nil{t.Fatal("activation recovery did not preserve intent and event")}
}
