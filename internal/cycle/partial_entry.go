package cycle

import (
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Initial partial removal is distinct from pending recovery. This
// internal contract is separate from ordinary intent dispatch.
type PartialEntryInspection struct {
 Lifecycle *LifecycleInspection `json:"lifecycle,omitempty"`
 Removal *PartialRemovalInspection `json:"removal,omitempty"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

type PartialEntryChoice string
const ExecutePartialForwardStart PartialEntryChoice = "start_partial_forward"

func partialEntryAllowed(i LifecycleInspection)bool{
 return i.Proposal.Action=="plan_partial_removal"&&!i.Proposal.NeedsSample&&!i.Proposal.ApplyEnabled&&i.PendingPhase==""&&i.PendingDigest==""&&i.Partial==nil&&i.BootID!=""&&i.CommittedDigest!=""&&i.IntentFingerprint!=""&&i.Drift.Classification=="intact"
}

// InspectPartialEntry selects only a canonical strict retained subset;
// other intent changes remain outside this contract. No quality probe.
func(g IntentGate)InspectPartialEntry(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection)(out PartialEntryInspection,err error){
 if !partialEntryAllowed(expected){return out,fmt.Errorf("initial partial lifecycle observation required")}
 if e:=g.partialAdapters(c);e!=nil{return out,e}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out=PartialEntryInspection{}}}()
 return g.inspectPartialEntryLocked(ctx,c,p,expected)
}
func(g IntentGate)inspectPartialEntryLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected LifecycleInspection)(out PartialEntryInspection,err error){
 if e:=ctx.Err();e!=nil{return out,e}
 got,e:=g.MetadataGate.inspectLifecycleLocked(ctx,c,p,"","");if e!=nil{return out,e}
 if !partialEntryAllowed(got)||!reflect.DeepEqual(got,expected){return out,fmt.Errorf("initial partial lifecycle changed")}
 v,e:=g.inspectPartialRemovalLocked(ctx,c,p);if e!=nil{return out,e}
 if v.Plan==nil||v.Record==nil||v.ApplyEnabled||!v.Routes.Complete||v.Routes.ApplyEnabled||v.Record.Identity==nil||v.Record.Identity.BeforeDigest!=got.CommittedDigest||v.Plan.Before.BootID!=got.BootID||v.Plan.After.IntentFingerprint!=got.IntentFingerprint{return out,fmt.Errorf("initial partial evidence incomplete")}
 again,e:=g.MetadataGate.inspectLifecycleLocked(ctx,c,p,"","");if e!=nil{return out,e}
 if !reflect.DeepEqual(got,again){return out,fmt.Errorf("initial partial lifecycle changed during proof")}
 if e=ctx.Err();e!=nil{return out,e}
 return PartialEntryInspection{Lifecycle:&again,Removal:&v,EvidenceComplete:true},nil
}

type boundPartialEntryGate struct{
 partialRemovalGate
 selected PartialEntryInspection
}

// Reconstruct only the original timestamp after fresh proof. No other
// field may change, including route evidence and canonical advisory record.
func(t *boundPartialEntryGate)PreparePartial(ctx context.Context)(control.Record,error){
 var zero control.Record
 fresh,e:=t.g.inspectPartialEntryLocked(ctx,t.c,t.p,*t.selected.Lifecycle);if e!=nil{return zero,e}
 want:=t.selected.Removal
 if fresh.Removal.Plan.After.CommittedUnix<want.Plan.After.CommittedUnix{return zero,fmt.Errorf("initial partial clock regressed")}
 keep:=map[string]bool{};for _,a:=range fresh.Removal.Plan.After.Kernel.Assignments{keep[a.IP]=true}
 q,e:=partialRemovalPair(fresh.Removal.Plan.Before,keep,fresh.Removal.Plan.After.IntentFingerprint,want.Plan.After.CommittedUnix);if e!=nil{return zero,e}
 r,e:=PartialRemovalRecord(q);if e!=nil{return zero,e}
 fresh.Removal.Plan=&q;fresh.Removal.Record=&r
 if !reflect.DeepEqual(fresh,t.selected){return zero,fmt.Errorf("selected initial partial proof changed")}
 return *want.Record,ctx.Err()
}

// ExecutePartialEntryObserved is an explicit offline internal entry.
// First proof is repeated before the controller writes its initial journal.
func(g IntentGate)ExecutePartialEntryObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,selected PartialEntryInspection,choice PartialEntryChoice)(control.ForwardResult,error){
 var zero control.ForwardResult
 if choice!=ExecutePartialForwardStart||selected.Lifecycle==nil||!partialEntryAllowed(*selected.Lifecycle)||!selected.EvidenceComplete||selected.ApplyEnabled||selected.Removal==nil||selected.Removal.Record==nil||selected.Removal.Plan==nil||selected.Removal.ApplyEnabled||!selected.Removal.Routes.Complete{return zero,fmt.Errorf("explicit initial partial execution choice required")}
 if e:=g.partialAdapters(c);e!=nil{return zero,e}
 r:=selected.Removal.Record
 q,e:=DecodePartialRemoval(*r);if e!=nil{return zero,e}
 if r.Phase!="partial_prepare"||len(r.Stages)!=0||r.PartialRemoval.Reverse!=nil||!reflect.DeepEqual(q,*selected.Removal.Plan){return zero,fmt.Errorf("canonical initial partial proposal required")}
 x,e:=control.RecordFingerprint(*r);if e!=nil{return zero,e}
 gate:=&boundPartialEntryGate{partialRemovalGate:partialRemovalGate{g:g,c:c,p:p},selected:selected}
 return c.PartialRemovalObserved(ctx,g.Runner,gate,x,false)
}
