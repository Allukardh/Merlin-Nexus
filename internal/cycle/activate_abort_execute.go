package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

// initialAbortGate deliberately has no Persist or sampling method.
// All evidence is re-read under the controller's lock.
type initialAbortGate struct{
 g IntentGate
 c control.Controller
 p config.AdaptiveProfile
 expected LifecycleInspection
 resume bool
 checked bool
}

// AbortInitialObserved requires the dedicated lifecycle action, never a
// generic blocked observation. No live entry point is exposed.
func(g IntentGate)AbortInitialObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,v LifecycleInspection,resume bool)(control.InitialAbortResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return control.InitialAbortResult{},fmt.Errorf("incomplete initial abort adapters")}
 action:="recover_initial_abort_start";if resume{action="recover_initial_abort"}
 if v.BootID==""||v.PendingDigest==""||v.IntentFingerprint==""||v.IntentStatus!=inventory.IntentZero||v.Proposal.ApplyEnabled||v.Proposal.NeedsSample||v.Proposal.Action!=action||v.LAN.Interface==""{return control.InitialAbortResult{},fmt.Errorf("%w: explicit observed zero selection and dedicated action required",control.ErrRecoveryRequired)}
 if resume&&!control.IsInitialAbortPhase(v.PendingPhase)||!resume&&!control.GuardedInitialAbortPhase(v.PendingPhase){return control.InitialAbortResult{},fmt.Errorf("initial abort observed phase mismatch")}
 t:=&initialAbortGate{g:g,c:c,p:p,expected:v,resume:resume}
 return c.AbortInitialObserved(ctx,g.Runner,t,v.PendingDigest,resume)
}

func(t *initialAbortGate)match(r control.Record)error{
 q,e:=DecodeInitialAbort(r);if e!=nil{return e}
 v:=t.expected
 if v.BootID!=q.Abandoned.BootID||v.IntentFingerprint!=q.ZeroFingerprint||!reflect.DeepEqual(v.LAN,q.Abandoned.LAN)||v.CommittedDigest!=r.Identity.BeforeDigest||v.CommittedIntentFingerprint!=q.Original.Transition.PreviousIntentFingerprint{return fmt.Errorf("initial abort observation differs from prior or native zero scope")}
 if q.Prior==nil&&(v.CommittedDigest!=""||v.CommittedIntentFingerprint!=""){return fmt.Errorf("initial abort absent prior observation mismatch")}
 return nil
}
func(t *initialAbortGate)PrepareAbort(ctx context.Context,original control.Record)(control.Record,error){
 if t.resume||original.Phase!=t.expected.PendingPhase{return control.Record{},fmt.Errorf("initial abort original phase changed")}
 v,e:=t.g.inspectInitialAbortLocked(ctx,t.c,t.p,t.expected.PendingDigest);if e!=nil{return control.Record{},e}
 if v.Record==nil||v.Plan==nil||!v.Routes.Complete{return control.Record{},fmt.Errorf("initial abort preparation incomplete")}
 if e=t.match(*v.Record);e!=nil{return control.Record{},e}
 return *v.Record,nil
}
func(t *initialAbortGate)AuditAbort(ctx context.Context,r control.Record,stage control.InitialAbortStageInspection)error{
 if e:=t.match(r);e!=nil{return e}
 x,e:=control.RecordFingerprint(r);if e!=nil{return e}
 if t.resume&&!t.checked&&(r.Phase!=t.expected.PendingPhase||x!=t.expected.PendingDigest){return fmt.Errorf("initial abort pending observation changed")}
 v,e:=t.g.inspectPendingInitialAbortLocked(ctx,t.c,t.p,x);if e!=nil{return e}
 if !v.EvidenceComplete||!reflect.DeepEqual(v.Stage,stage){return fmt.Errorf("initial abort structural evidence changed")}
 switch r.Phase{
 case "activate_abort_verify","activate_abort_release","activate_abort_cleanup":
  if !v.NativeProofRequired||!v.Routes.Complete{return fmt.Errorf("initial abort native proof required")}
 }
 t.checked=true
 return ctx.Err()
}
