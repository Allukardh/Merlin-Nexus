package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

type partialRemovalGate struct{
 g IntentGate
 c control.Controller
 p config.AdaptiveProfile
 expected *control.Record
}
func(g IntentGate)partialAdapters(c control.Controller)error{
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return fmt.Errorf("incomplete partial removal adapters")}
 return nil
}

// ExecutePartialRemovalObserved requires the exact advisory record.
// The observation is re-proven under lock, without sampling or reranking.
func(g IntentGate)ExecutePartialRemovalObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,observed control.Record)(control.ForwardResult,error){
 if e:=g.partialAdapters(c);e!=nil{return control.ForwardResult{},e}
 if observed.Phase!="partial_prepare"||len(observed.Stages)!=0{return control.ForwardResult{},fmt.Errorf("initial partial proposal required")}
 if _,e:=DecodePartialRemoval(observed);e!=nil{return control.ForwardResult{},e}
 x,e:=control.RecordFingerprint(observed);if e!=nil{return control.ForwardResult{},e}
 t:=&partialRemovalGate{g:g,c:c,p:p,expected:&observed}
 return c.PartialRemovalObserved(ctx,g.Runner,t,x,false)
}
func(g IntentGate)ResumePartialRemovalObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.ForwardResult,error){
 if e:=g.partialAdapters(c);e!=nil{return control.ForwardResult{},e}
 t:=&partialRemovalGate{g:g,c:c,p:p}
 return c.PartialRemovalObserved(ctx,g.Runner,t,digest,true)
}
func(t *partialRemovalGate)PreparePartial(ctx context.Context)(control.Record,error){
 if t.expected==nil{return control.Record{},fmt.Errorf("observed partial proposal required")}
 want,e:=DecodePartialRemoval(*t.expected);if e!=nil{return control.Record{},e}
 fresh,e:=t.g.inspectPartialRemovalLocked(ctx,t.c,t.p);if e!=nil{return control.Record{},e}
 if fresh.Plan==nil||fresh.Record==nil||!fresh.Routes.Complete{return control.Record{},fmt.Errorf("partial proposal proof incomplete")}
 // Preserve the observed commit timestamp rather than substituting a
 // freshly ranked policy. The immutable observation may age, but only
 // if fresh native proof and monotonic time still bind the same pair.
 if fresh.Plan.After.CommittedUnix<want.After.CommittedUnix{return control.Record{},fmt.Errorf("partial proposal clock regressed")}
 keep:=map[string]bool{};for _,a:=range fresh.Plan.After.Kernel.Assignments{keep[a.IP]=true}
 q,e:=partialRemovalPair(fresh.Plan.Before,keep,fresh.Plan.After.IntentFingerprint,want.After.CommittedUnix);if e!=nil{return control.Record{},e}
 if !reflect.DeepEqual(q,want){return control.Record{},fmt.Errorf("observed partial policy changed")}
 return *t.expected,nil
}
func(t *partialRemovalGate)AuditPartial(ctx context.Context,r control.Record,stage control.PartialRemovalStageInspection)(string,error){
 x,e:=control.RecordFingerprint(r);if e!=nil{return "",e}
 v,e:=t.g.inspectPendingPartialRemovalLocked(ctx,t.c,t.p,x);if e!=nil{return "",e}
 if !v.EvidenceComplete||!reflect.DeepEqual(v.Stage,stage)||!v.Routes.Retained.Complete{return "",fmt.Errorf("partial stage changed during audit")}
 if r.Phase!="partial_rules"&&!v.Routes.Complete{return "",fmt.Errorf("combined route proof required")}
 return v.CommittedSide,ctx.Err()
}
func(t *partialRemovalGate)PersistPartial(ctx context.Context,r control.Record)error{
 if r.Phase!="partial_persist"{return fmt.Errorf("partial persist outside its phase")}
 q,e:=DecodePartialRemoval(r);if e!=nil{return e}
 x,e:=control.RecordFingerprint(r);if e!=nil{return e}
 v,e:=t.g.inspectPendingPartialRemovalLocked(ctx,t.c,t.p,x);if e!=nil{return e}
 if !v.EvidenceComplete||v.ProofBoundary!="after"||!v.Routes.Complete||v.CommittedSide!="before"{return fmt.Errorf("partial persist requires exact prior and combined after proof")}
 if e=ctx.Err();e!=nil{return e}
 return t.g.Store.Save(q.After,q.Before.BootID)
}
