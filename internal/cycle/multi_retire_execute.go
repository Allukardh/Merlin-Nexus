package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// expandedRetirementGate is used only by explicit internal controller
// entries and the internal worker. No live CLI, hook or scheduler dispatch.
type expandedRetirementGate struct{
 g IntentGate
 c control.Controller
 p config.AdaptiveProfile
 expected *LifecycleInspection
}
func(g IntentGate)expandedGate(c control.Controller,p config.AdaptiveProfile)(expandedRetirementGate,error){
 t:=expandedRetirementGate{g:g,c:c,p:p}
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return t,fmt.Errorf("incomplete expanded retirement adapters")}
 return t,nil
}
func(g IntentGate)RetireExpanded(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(control.ForwardResult,error){
 t,e:=g.expandedGate(c,p);if e!=nil{return control.ForwardResult{},e}
 return c.RetireExpanded(ctx,g.Runner,t)
}
// RetireExpandedObserved is the worker's bound initial entry.
// It compares its original observation under the writer lock before
// creating any journal or changing kernel state.
func(g IntentGate)RetireExpandedObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection)(control.ForwardResult,error){
 t,e:=g.expandedGate(c,p);if e!=nil{return control.ForwardResult{},e}
 if expected.Proposal.Action!="plan_expanded_retirement"||expected.Proposal.ApplyEnabled||expected.Proposal.NeedsSample||expected.PendingPhase!=""||expected.PendingDigest!=""||expected.BootID==""||expected.IntentFingerprint==""||expected.CommittedIntentFingerprint==""||expected.CommittedDigest==""{return control.ForwardResult{},fmt.Errorf("expanded retirement observation required")}
 t.expected=&expected
 return c.RetireExpanded(ctx,g.Runner,t)
}
func(g IntentGate)ResumeExpandedRetirementObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.ForwardResult,error){
 t,e:=g.expandedGate(c,p);if e!=nil{return control.ForwardResult{},e}
 return c.ResumeExpandedRetirementObserved(ctx,g.Runner,t,digest)
}
func(g IntentGate)RollbackExpandedRetirementObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.RetirementRollbackResult,error){
 t,e:=g.expandedGate(c,p);if e!=nil{return control.RetirementRollbackResult{},e}
 return c.RollbackExpandedRetirementObserved(ctx,g.Runner,t,digest)
}

// The first audit of recovery additionally binds the observed committed
// side. Later phase transitions may legitimately persist the idle side;
// do not compare the initial committed digest after that transition.
type boundExpandedRecoveryGate struct{
 expandedRetirementGate
 observation LifecycleInspection
 checked bool
}
func(t *boundExpandedRecoveryGate)Audit(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 if !t.checked{
  a,b,e:=t.state(ctx,r);if e!=nil{return e}
  v:=t.observation
  if v.PendingPhase!=r.Phase||v.BootID!=a.BootID||v.IntentFingerprint!=b.IntentFingerprint||!reflect.DeepEqual(v.LAN,b.LAN){return fmt.Errorf("expanded recovery observation changed")}
  st,e:=t.g.Store.Load(a.BootID);if e!=nil{return e};if st==nil{return fmt.Errorf("missing committed recovery state")}
  x,e:=runtime.Digest(*st);if e!=nil{return e}
  if x!=v.CommittedDigest||st.IntentFingerprint!=v.CommittedIntentFingerprint{return fmt.Errorf("expanded recovery committed side changed")}
 }
 if e:=t.expandedRetirementGate.Audit(ctx,r,live);e!=nil{return e}
 t.checked=true
 return nil
}
func(g IntentGate)boundExpandedRecovery(c control.Controller,p config.AdaptiveProfile,v LifecycleInspection,action string)(*boundExpandedRecoveryGate,error){
 t,e:=g.expandedGate(c,p);if e!=nil{return nil,e}
 if v.Proposal.Action!=action||v.Proposal.ApplyEnabled||v.Proposal.NeedsSample||v.PendingPhase==""||v.PendingDigest==""||v.BootID==""||v.CommittedDigest==""||v.CommittedIntentFingerprint==""||v.IntentFingerprint==""{return nil,fmt.Errorf("expanded recovery observation required")}
 return &boundExpandedRecoveryGate{expandedRetirementGate:t,observation:v},nil
}
func(g IntentGate)ResumeExpandedRetirementBound(ctx context.Context,c control.Controller,p config.AdaptiveProfile,v LifecycleInspection)(control.ForwardResult,error){
 t,e:=g.boundExpandedRecovery(c,p,v,"recover_expanded_retirement");if e!=nil{return control.ForwardResult{},e}
 return c.ResumeExpandedRetirementObserved(ctx,g.Runner,t,v.PendingDigest)
}
func(g IntentGate)RollbackExpandedRetirementBound(ctx context.Context,c control.Controller,p config.AdaptiveProfile,v LifecycleInspection)(control.RetirementRollbackResult,error){
 t,e:=g.boundExpandedRecovery(c,p,v,"recover_expanded_retirement_rollback");if e!=nil{return control.RetirementRollbackResult{},e}
 return c.RollbackExpandedRetirementObserved(ctx,g.Runner,t,v.PendingDigest)
}

func(t expandedRetirementGate)Prepare(ctx context.Context)(control.Record,error){
 v,e:=t.g.inspectExpandedRetirementLocked(ctx,t.c,t.p)
 if e!=nil{return control.Record{},e}
 if v.Record==nil||!v.Routes.Complete{return control.Record{},fmt.Errorf("expanded retirement preparation incomplete")}
 if t.expected!=nil{
  a,b,e:=DecodeExpandedRetirement(*v.Record);if e!=nil{return control.Record{},e}
  if e=t.matchExpected(*v.Record,a,b);e!=nil{return control.Record{},e}
 }
 return *v.Record,nil
}
func(t expandedRetirementGate)matchExpected(r control.Record,a,b runtime.Record)error{
 if t.expected==nil{return nil}
 v:=t.expected
 if v.BootID!=b.BootID||v.IntentFingerprint!=b.IntentFingerprint||v.CommittedDigest!=r.Identity.BeforeDigest||v.CommittedIntentFingerprint!=a.IntentFingerprint||!reflect.DeepEqual(v.LAN,b.LAN){return fmt.Errorf("expanded retirement differs from observed prior or native evidence")}
 return nil
}
func(t expandedRetirementGate)state(ctx context.Context,r control.Record)(a,b runtime.Record,err error){
 a,b,e:=DecodeExpandedRetirement(r);if e!=nil{return a,b,e}
 if e=t.matchExpected(r,a,b);e!=nil{return a,b,e}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return a,b,e};if boot!=a.BootID{return a,b,runtime.ErrDifferentBoot}
 st,e:=t.g.Store.Load(boot);if e!=nil{return a,b,e}
 if _,e=expandedRetirementCommittedSide(r,st);e!=nil{return a,b,e}
 fp,e:=t.p.Fingerprint();if e!=nil{return a,b,e}
 if fp!=a.ProfileFingerprint||t.p.Name!=a.Profile||t.g.Clock().Unix()<b.CommittedUnix{return a,b,fmt.Errorf("retirement profile or clock changed")}
 return a,b,ctx.Err()
}
func(t expandedRetirementGate)Audit(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 now:=t.g.Clock().Unix()
 s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if e=expandedNativeScope(s,a,b,now,live.Ledger);e!=nil{return e}
 v:=preflight.Audit(ctx,t.g.Runner,s,live.Ledger,live.Observed)
 if !v.Ready||!reflect.DeepEqual(v.LAN,b.LAN){return fmt.Errorf("expanded retirement native audit: %v",v.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 next,e:=control.InspectExpandedRetirementStage(ctx,t.g.Runner,r);if e!=nil{return e}
 if !reflect.DeepEqual(next.Plan,live){return fmt.Errorf("retirement shape changed during audit")}
 // Recheck native inputs after structural inspection, including every
 // affected neighbor address. This is not a lock on firmware writers.
 now2:=t.g.Clock().Unix();s2:=discovery.Read(ctx,t.g.Runner,t.g.Files,now2)
 if e=expandedNativeScope(s2,a,b,now2,live.Ledger);e!=nil{return e}
 if now2<now||s.IntentFingerprint!=s2.IntentFingerprint||s.Rules4!=s2.Rules4||s.Rules6!=s2.Rules6||!reflect.DeepEqual(s.WAN4,s2.WAN4)||!reflect.DeepEqual(s.WAN6,s2.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,a),affectedNeighborKeys(s2,a)){return fmt.Errorf("retirement native evidence changed during audit")}
 _,_,e=t.state(ctx,r)
 return e
}
func(t expandedRetirementGate)prove(ctx context.Context,r control.Record,kind string)error{
 read:=func()(control.RetirementStageInspection,error){
  v,e:=control.InspectExpandedRetirementStage(ctx,t.g.Runner,r);if e!=nil{return v,e}
  return v,t.Audit(ctx,r,v.Plan)
 }
 before,e:=read();if e!=nil{return e}
 switch kind{
 case "cutover":
  if r.Phase!="retire_prepare"&&r.Phase!="retire_guard"&&r.Phase!="retire_rules"{return fmt.Errorf("invalid cutover phase")}
  _,e=t.g.proveExpandedRetirementRoutes(ctx,r,true)
 case "native":
  switch r.Phase{case "retire_verify","retire_persist","retire_release","retire_cleanup":default:return fmt.Errorf("invalid native proof phase")}
  _,e=t.g.proveExpandedRetirementRoutes(ctx,r,false)
 case "prior":
  _,e=t.g.proveExpandedRestoredRoutes(ctx,r)
 default:return fmt.Errorf("unknown retirement proof")
 }
 if e!=nil{return e}
 after,e:=read();if e!=nil{return e}
 if !reflect.DeepEqual(before,after){return fmt.Errorf("retirement shape changed during route proof")}
 return ctx.Err()
}
func(t expandedRetirementGate)VerifyCutover(ctx context.Context,r control.Record)error{return t.prove(ctx,r,"cutover")}
func(t expandedRetirementGate)Verify(ctx context.Context,r control.Record)error{return t.prove(ctx,r,"native")}
func(t expandedRetirementGate)VerifyPrior(ctx context.Context,r control.Record)error{return t.prove(ctx,r,"prior")}
func(t expandedRetirementGate)Persist(ctx context.Context,r control.Record)error{
 if r.Phase!="retire_persist"{return fmt.Errorf("retirement persistence requires persist phase")}
 if e:=t.Verify(ctx,r);e!=nil{return e}
 _,b,e:=t.state(ctx,r);if e!=nil{return e}
 return t.g.Store.Save(b,b.BootID)
}
