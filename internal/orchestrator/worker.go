// Package orchestrator coordinates one bounded worker pass using injected
// inspection and execution adapters. No firmware command or live CLI is wired.
package orchestrator

import(
 "context"
 "errors"
 "fmt"
 "path/filepath"
 "strings"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/schedule"
)
const DefaultWorkerLock="/tmp/nexus/locks/worker.lock"
const DefaultPassTimeout=3*time.Minute
type Work struct{
 Inspection cycle.LifecycleInspection
 Action string
 NeedsSample bool
 Due schedule.Due
}
type Outcome struct{
 Complete bool
 Reconciled bool
 Probed bool
}
type Worker struct{
 Mailbox schedule.MailboxStore
 Policy schedule.Policy
 PassTimeout time.Duration
 WorkerLock,ControlLock string
 BootID func()(string,error)
 Clock func()int64
 Inspect func(context.Context)(cycle.LifecycleInspection,error)
 Dispatch func(context.Context,Work)(Outcome,error)
}
type Result struct{
 Action string `json:"action"`
 Status string `json:"status"`
 ElapsedMillis int64 `json:"elapsed_ms"`
 DeadlineExceeded bool `json:"deadline_exceeded"`
 WorkCompleted bool `json:"work_completed"`
 CadenceRecorded bool `json:"cadence_recorded"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func(w Worker)validate()error{
 if w.BootID==nil||w.Clock==nil||w.Inspect==nil||w.Dispatch==nil{return fmt.Errorf("worker adapters required")}
 seen:=map[string]bool{}
 for _,v:=range []string{w.WorkerLock,w.ControlLock,w.Mailbox.Path,w.Mailbox.LockPath}{
  if v==""||!filepath.IsAbs(v)||seen[filepath.Clean(v)]{return fmt.Errorf("worker paths must be absolute and distinct")}
  seen[filepath.Clean(v)]=true
 }
 if filepath.Clean(w.WorkerLock)==runlock.DefaultPath{return fmt.Errorf("worker cannot hold control lock")}
 if w.PassTimeout<0||w.PassTimeout>10*time.Minute||(w.PassTimeout>0&&w.PassTimeout<time.Second){return fmt.Errorf("invalid worker pass timeout")}
 return w.Policy.Validate()
}
// RunOnce serializes worker passes separately from the control lock.
// Inspection may briefly acquire the control lock, but must return with
// it released. Dispatch may collect samples then call a specialist gate.
// The mailbox is never locked over inspection, probes or kernel work.
// Successful dispatch is not retried here if recording completion fails.
func(w Worker)RunOnce(ctx context.Context)(out Result,err error){
 out.Status="blocked"
 start:=time.Now()
 defer func(){out.ElapsedMillis=time.Since(start).Milliseconds()}()
 if e:=w.validate();e!=nil{return out,e}
 budget:=w.PassTimeout;if budget==0{budget=DefaultPassTimeout}
 ctx,cancel:=context.WithTimeout(ctx,budget);defer cancel()
 defer func(){out.DeadlineExceeded=errors.Is(ctx.Err(),context.DeadlineExceeded)}()
 if e:=ctx.Err();e!=nil{return out,e}
 lease,e:=runlock.Acquire(w.WorkerLock);if e!=nil{if errors.Is(e,runlock.ErrBusy){out.Status="busy"};return out,e}
 defer func(){err=errors.Join(err,lease.Release())}()
 if e=ctx.Err();e!=nil{return out,e}
 boot,e:=w.BootID();if e!=nil{return out,e}
 now:=w.Clock()
 m,e:=w.Mailbox.Load(boot,now);if e!=nil{return out,e}
 i,e:=w.Inspect(ctx);if e!=nil{return out,e}
 if i.BootID!=boot{return out,fmt.Errorf("inspection boot changed")}
 out.Action=i.Proposal.Action
 if i.Proposal.ApplyEnabled{return out,fmt.Errorf("unexpected apply permission in advisory inspection")}
 // Initial partial removal, like pending partial recovery, requires a
 // separate explicit choice. Do not probe, dispatch or consume events.
 if i.Proposal.Action=="blocked"||i.Proposal.Action=="plan_partial_removal"{return out,nil}
 pending:=i.PendingPhase!=""
 if pending!=strings.HasPrefix(i.Proposal.Action,"recover_"){return out,fmt.Errorf("pending recovery mismatch")}
 now=w.Clock()
 due,e:=schedule.Evaluate(w.Policy,m.Pending,now,m.LastReconcileUnix,m.LastProbeUnix,pending);if e!=nil{return out,e}
 action:=i.Proposal.Action
 sample:=i.Proposal.NeedsSample
 // Idle/repair/retirement do not become probe jobs merely because the
 // probe timer is due. Missing repair and changed intent are urgent even
 // when the periodic cadence is not due.
 lightDue:=m.LastReconcileUnix==0||now-m.LastReconcileUnix>=w.Policy.ReconcileSec||due.EventGeneration!=0
 switch action{
 case "enter_idle":
  if !lightDue{out.Status="not_due";return out,nil}
 case "plan_cycle":
  if !due.Reconcile{out.Status="not_due";return out,nil}
  if !due.Probe&&due.EventReasons&(schedule.Tunnel|schedule.Startup)==0{action="check_active";sample=false}
 case "repair","plan_bootstrap","plan_activation","plan_retirement","plan_intent","plan_profile","recover_activation","recover_bootstrap","recover_retirement","recover_retirement_rollback","plan_expanded_retirement","recover_expanded_retirement","recover_expanded_retirement_rollback","recover_initial_abort_start","recover_initial_abort","recover_forward","recover_repair","recover_intent","recover_cycle":
 default:return out,fmt.Errorf("unsupported lifecycle action %q",action)
 }
 out.Action=action
 if e=ctx.Err();e!=nil{return out,e}
 out.Status="dispatch_failed"
 result,e:=w.Dispatch(ctx,Work{Inspection:i,Action:action,NeedsSample:sample,Due:due})
 if e!=nil{return out,e}
 if !result.Complete{out.Status="incomplete";return out,ctx.Err()}
 if !result.Reconciled||sample&&!result.Probed||!sample&&result.Probed{return out,fmt.Errorf("dispatch completion evidence inconsistent")}
 out.WorkCompleted=true;out.Status="completion_unrecorded"
 if e=ctx.Err();e!=nil{return out,e}
 // Post-observation is deliberately separate from the dispatch result:
 // a journal left behind or a boot change cannot acknowledge events.
 after,e:=w.Inspect(ctx);if e!=nil{return out,e}
 if after.BootID!=boot||after.PendingPhase!=""||after.Proposal.ApplyEnabled{return out,fmt.Errorf("post-work observation not coherent")}
 b,e:=w.BootID();if e!=nil{return out,e};if b!=boot{return out,fmt.Errorf("boot changed during worker")}
 if pending{
  // Recovery may restore a prior policy while current native intent
  // differs. Do not mark reconciliation complete or acknowledge events.
  out.Status="recovered_recheck_required";return out,nil
 }
 if after.Proposal.Action!="plan_cycle"&&after.Proposal.Action!="enter_idle"{return out,fmt.Errorf("post-work state not reconciled")}
 if after.IntentFingerprint!=i.IntentFingerprint{return out,fmt.Errorf("intent changed during worker")}
 if after.CommittedDigest==""||after.CommittedIntentFingerprint!=after.IntentFingerprint||after.Drift.Classification!="intact"{return out,fmt.Errorf("post-work committed policy not intact")}
 if e=ctx.Err();e!=nil{return out,e}
 _,e=w.Mailbox.Complete(boot,schedule.Completion{Reconciled:true,Probed:result.Probed,EventGeneration:due.EventGeneration},w.Clock())
 if e!=nil{return out,e}
 out.CadenceRecorded=true;out.Status="complete"
 return out,nil
}
