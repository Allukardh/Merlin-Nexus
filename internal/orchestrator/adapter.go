package orchestrator

import(
 "context"
 "fmt"
 "reflect"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/repair"
 "github.com/Allukardh/Merlin-Nexus/internal/recovery"
)
// Adapter is internal wiring, not a firmware entry point. The caller
// supplies the runner and a sample collector that runs outside control
// lock. Unsupported workflows refuse rather than fall through to apply.
type Adapter struct{
 Gate cycle.IntentGate
 Controller control.Controller
 Profile config.AdaptiveProfile
 Sample func(context.Context)(health.Sample,error)
}
func(a Adapter)Inspect(ctx context.Context)(cycle.LifecycleInspection,error){return a.Gate.MetadataGate.InspectLifecycle(ctx,a.Controller,a.Profile)}
func(a Adapter)Dispatch(ctx context.Context,w Work)(out Outcome,err error){
 expected:=w.Inspection
 check:=func()error{
  v,e:=a.Inspect(ctx);if e!=nil{return e}
  if !reflect.DeepEqual(v,expected){return fmt.Errorf("worker observation changed before specialist dispatch")}
  return nil
 }
 if w.Action!="check_active"&&w.Action!=expected.Proposal.Action{return out,fmt.Errorf("worker action differs from inspection")}
 if expected.Proposal.ApplyEnabled||expected.Proposal.Action=="blocked"{return out,fmt.Errorf("invalid worker proposal")}
 // Only these explicitly wired operations are supported.
 needsSample:=false
 switch w.Action{
 case "check_active","enter_idle","repair","recover_repair","plan_retirement","recover_retirement","recover_retirement_rollback","plan_expanded_retirement","recover_expanded_retirement","recover_expanded_retirement_rollback","recover_initial_abort_start","recover_initial_abort","recover_intent","recover_cycle":
 case "plan_activation","recover_activation","recover_forward","plan_profile","plan_intent","plan_cycle","plan_bootstrap","recover_bootstrap":needsSample=true
 default:return out,fmt.Errorf("specialist dispatch not wired: %s",w.Action)
 }
 if strings.HasPrefix(w.Action,"recover_")&&(expected.PendingPhase==""||expected.PendingDigest==""){return out,fmt.Errorf("pending recovery observation required")}
 if w.NeedsSample!=needsSample{return out,fmt.Errorf("invalid dispatch sample requirement")}
 if err=check();err!=nil{return out,err}
 var sample health.Sample
 if needsSample{
  if a.Sample==nil{return out,fmt.Errorf("sample collector unavailable")}
  sample,err=a.Sample(ctx);if err!=nil{return out,err}
  if err=check();err!=nil{return out,err}
 }
 g:=a.Gate;c:=a.Controller;p:=a.Profile
 r:=repair.Gate{Runner:g.Runner,Files:g.Files,Store:g.Store,Hooks:g.Hooks,Clock:g.Clock}
 rec:=recovery.Gate{Runner:g.Runner,Files:g.Files,Store:g.Store,Hooks:g.Hooks,Clock:g.Clock}
 done:=false
 switch w.Action{
 case "plan_cycle":var v cycle.StableResult;v,err=g.ExecuteStable(ctx,c,p,sample,expected);done=v.Complete
 case "check_active":err=g.CheckActive(ctx,c,p,expected);done=err==nil
 case "enter_idle":var v cycle.IdleResult;v,err=g.MetadataGate.EnterIdle(ctx,c,p);done=v.Action=="idle_committed"||v.Action=="idle_unchanged"
 case "repair":var v control.RepairResult;v,err=r.Repair(ctx,c);done=v.Complete
 case "recover_repair":var v control.RepairResult;v,err=r.ResumeObserved(ctx,c,expected.PendingDigest);done=v.Complete
 case "plan_retirement":var v control.ForwardResult;v,err=g.Retire(ctx,c,p,false);done=v.Complete&&v.Committed
 case "recover_retirement":var v control.ForwardResult;v,err=g.ResumeRetirementObserved(ctx,c,p,expected.PendingDigest);done=v.Complete&&v.Committed
 case "recover_retirement_rollback":var v control.RetirementRollbackResult;v,err=g.RollbackRetirementObserved(ctx,c,p,expected.PendingDigest);done=v.Complete&&v.Restored
 case "plan_expanded_retirement":var v control.ForwardResult;v,err=g.RetireExpandedObserved(ctx,c,p,expected);done=v.Complete&&v.Committed
 case "recover_expanded_retirement":var v control.ForwardResult;v,err=g.ResumeExpandedRetirementBound(ctx,c,p,expected);done=v.Complete&&v.Committed
 case "recover_expanded_retirement_rollback":var v control.RetirementRollbackResult;v,err=g.RollbackExpandedRetirementBound(ctx,c,p,expected);done=v.Complete&&v.Restored
 case "recover_initial_abort_start","recover_initial_abort":var v control.InitialAbortResult;v,err=g.AbortInitialObserved(ctx,c,p,expected,w.Action=="recover_initial_abort");done=v.Complete
 case "plan_bootstrap","recover_bootstrap":var v control.ForwardResult;v,err=g.Bootstrap(ctx,c,p,sample,w.Action=="recover_bootstrap",expected);done=v.Complete&&v.Committed
 case "plan_activation","recover_activation":var v control.ForwardResult;v,err=g.ActivateObserved(ctx,c,p,sample,w.Action=="recover_activation",expected);done=v.Complete&&v.Committed
 case "recover_forward":var v control.ForwardResult;v,err=g.ResumeForwardObserved(ctx,c,p,sample,expected.PendingDigest);done=v.Complete&&v.Committed
 case "plan_profile","plan_intent":var v cycle.IntentDispatchResult;v,err=g.ExecuteIntent(ctx,c,p,sample,expected);done=v.Complete
 case "recover_intent":var v control.RecoveryResult;v,err=g.RecoverObserved(ctx,c,expected.PendingDigest);done=v.Cleared
 case "recover_cycle":var v control.RecoveryResult;v,err=rec.RecoverObserved(ctx,c,expected.PendingDigest);done=v.Cleared
 }
 if err!=nil{return out,err}
 if done{return Outcome{Complete:true,Reconciled:true,Probed:needsSample},nil}
 return out,nil
}
