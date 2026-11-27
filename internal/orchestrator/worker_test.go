package orchestrator

import(
 "context"
 "errors"
 "path/filepath"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/schedule"
)
const boot="12345678-1234-1234-1234-123456789abc"
func observed(action string,sample bool)cycle.LifecycleInspection{return cycle.LifecycleInspection{BootID:boot,IntentFingerprint:"native",CommittedIntentFingerprint:"native",CommittedDigest:"committed",Drift:drift.Report{Classification:"intact"},Proposal:cycle.LifecycleProposal{Action:action,NeedsSample:sample}}}
func fixture(t *testing.T)(Worker,*int64){
 t.Helper();root:=filepath.Join(t.TempDir(),"private");now:=int64(100)
 w:=Worker{Mailbox:schedule.MailboxStore{Path:filepath.Join(root,"events"),LockPath:filepath.Join(root,"locks","events")},Policy:schedule.DefaultPolicy(),WorkerLock:filepath.Join(root,"locks","worker"),ControlLock:filepath.Join(root,"locks","control"),BootID:func()(string,error){return boot,nil},Clock:func()int64{return now},Inspect:func(context.Context)(cycle.LifecycleInspection,error){return observed("plan_cycle",true),nil}}
 w.Dispatch=func(context.Context,Work)(Outcome,error){t.Fatal("unexpected dispatch");return Outcome{},nil}
 return w,&now
}
func TestWorkerEventDuringWorkAndIndependentLocks(t *testing.T){
 w,now:=fixture(t);ctx:=context.Background()
 if _,e:=w.Mailbox.Complete(boot,schedule.Completion{Reconciled:true,Probed:true},90);e!=nil{t.Fatal(e)}
 if _,e:=w.Mailbox.Enqueue(boot,schedule.Firewall,98);e!=nil{t.Fatal(e)}
 w.Dispatch=func(_ context.Context,v Work)(Outcome,error){
  if v.Action!="check_active"||v.NeedsSample||v.Due.EventGeneration!=1{t.Fatal(v)}
  if _,e:=runlock.Acquire(w.WorkerLock);!errors.Is(e,runlock.ErrBusy){t.Fatal("worker lease absent",e)}
  l,e:=runlock.Acquire(w.ControlLock);if e!=nil{t.Fatal("worker held control lock",e)};if e=l.Release();e!=nil{t.Fatal(e)}
  *now=101
  if _,e=w.Mailbox.Enqueue(boot,schedule.Tunnel,*now);e!=nil{t.Fatal("mailbox blocked",e)}
  return Outcome{Complete:true,Reconciled:true},nil
 }
 got,e:=w.RunOnce(ctx);if e!=nil||!got.CadenceRecorded||!got.WorkCompleted||got.Status!="complete"{t.Fatal(got,e)}
 m,e:=w.Mailbox.Load(boot,*now);if e!=nil||m.Pending.Generation!=2||m.Pending.Reasons!=schedule.Firewall|schedule.Tunnel||m.LastReconcileUnix!=101||m.LastProbeUnix!=90{t.Fatal(m,e)}
}
func TestWorkerBlockedIncompleteAndFailedDoNotAck(t *testing.T){
 for _,mode:=range []string{"blocked","incomplete","failed","post_pending","post_changed","post_uncommitted"}{t.Run(mode,func(t *testing.T){
  w,now:=fixture(t);ctx:=context.Background()
  before,e:=w.Mailbox.Enqueue(boot,schedule.Director,98);if e!=nil{t.Fatal(e)}
  calls:=0;w.Inspect=func(context.Context)(cycle.LifecycleInspection,error){
   calls++;v:=observed("plan_activation",true)
   if mode=="blocked"{v.Proposal.Action="blocked"}
   if calls>1{v=observed("plan_cycle",true);if mode=="post_pending"{v.PendingPhase="activate_release"};if mode=="post_changed"{v.IntentFingerprint="changed"};if mode=="post_uncommitted"{v.CommittedIntentFingerprint="previous"}}
   return v,nil
  }
  if mode!="blocked"{w.Dispatch=func(context.Context,Work)(Outcome,error){
   if mode=="failed"{return Outcome{},errors.New("injected failure")}
   return Outcome{Complete:mode!="incomplete",Reconciled:true,Probed:true},nil
  }}
  out,_:=w.RunOnce(ctx);if out.CadenceRecorded{t.Fatal("acknowledged",out)}
  m,e:=w.Mailbox.Load(boot,*now);if e!=nil||m!=before{t.Fatal("mailbox changed",m,e)}
 })}
}
func TestWorkerRecoveryAndIdleCadence(t *testing.T){
 w,now:=fixture(t);ctx:=context.Background()
 before,e:=w.Mailbox.Enqueue(boot,schedule.Firewall,98);if e!=nil{t.Fatal(e)}
 calls:=0;w.Inspect=func(context.Context)(cycle.LifecycleInspection,error){calls++;v:=observed("recover_activation",true);if calls==1{v.PendingPhase="activate_rules"}else{v=observed("plan_cycle",true)};return v,nil}
 w.Dispatch=func(_ context.Context,v Work)(Outcome,error){if !v.Due.Recovery||!v.NeedsSample||v.Due.EventGeneration!=0{t.Fatal(v)};return Outcome{Complete:true,Reconciled:true,Probed:true},nil}
 out,e:=w.RunOnce(ctx);if e!=nil||out.Status!="recovered_recheck_required"||out.CadenceRecorded{t.Fatal(out,e)}
 m,e:=w.Mailbox.Load(boot,*now);if e!=nil||m!=before{t.Fatal(m,e)}
 w,now=fixture(t);w.Inspect=func(context.Context)(cycle.LifecycleInspection,error){return observed("enter_idle",false),nil}
 if _,e=w.Mailbox.Complete(boot,schedule.Completion{Reconciled:true},99);e!=nil{t.Fatal(e)}
 out,e=w.RunOnce(ctx);if e!=nil||out.Status!="not_due"{t.Fatal(out,e)}
}
func TestWorkerLeaseAndCompletionContention(t *testing.T){
 w,now:=fixture(t);ctx:=context.Background()
 lock,e:=runlock.Acquire(w.WorkerLock);if e!=nil{t.Fatal(e)}
 if _,e=w.RunOnce(ctx);!errors.Is(e,runlock.ErrBusy){t.Fatal("overlapping worker",e)}
 if e=lock.Release();e!=nil{t.Fatal(e)}
 before,e:=w.Mailbox.Enqueue(boot,schedule.Director,98);if e!=nil{t.Fatal(e)}
 var mailboxLock *runlock.Lock
 w.Dispatch=func(context.Context,Work)(Outcome,error){var e error;mailboxLock,e=runlock.Acquire(w.Mailbox.LockPath);if e!=nil{t.Fatal(e)};return Outcome{Complete:true,Reconciled:true,Probed:true},nil}
 out,e:=w.RunOnce(ctx);if !errors.Is(e,runlock.ErrBusy)||!out.WorkCompleted||out.CadenceRecorded||out.Status!="completion_unrecorded"{t.Fatal(out,e)}
 if e=mailboxLock.Release();e!=nil{t.Fatal(e)}
 m,e:=w.Mailbox.Load(boot,*now);if e!=nil||m!=before{t.Fatal(m,e)}
}
