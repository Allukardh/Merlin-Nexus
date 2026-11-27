package cycle

import(
 "context"
 "errors"
 "fmt"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type PartialRemovalPendingInspection struct{
 Phase string `json:"phase,omitempty"`
 Mode RetirementMode `json:"mode,omitempty"`
 JournalFingerprint string `json:"journal_fingerprint,omitempty"`
 CommittedSide string `json:"committed_side,omitempty"`
 Stage control.PartialRemovalStageInspection `json:"stage"`
 Routes routeverify.PartialRemovalResult `json:"routes"`
 ProofBoundary string `json:"proof_boundary,omitempty"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// At persist only, either immutable record may be committed. All
// earlier phases require the prior; release and cleanup require desired.
func partialRemovalCommittedSide(r control.Record,st *runtime.Record)(string,error){
 if r.PartialRemoval==nil||r.Identity==nil||st==nil{return "",fmt.Errorf("partial removal committed identity missing")}
 if st.BootID!=r.Identity.BootID{return "",runtime.ErrDifferentBoot}
 x,e:=runtime.Digest(*st);if e!=nil{return "",e}
 switch r.Phase{
 case "partial_release","partial_cleanup":if x==r.Identity.AfterDigest{return "after",nil}
 case "partial_persist":if x==r.Identity.BeforeDigest{return "before",nil};if x==r.Identity.AfterDigest{return "after",nil}
 default:if x==r.Identity.BeforeDigest{return "before",nil}
 }
 return "",fmt.Errorf("partial removal committed side incompatible with phase")
}

// At the mixed deletion boundary only retained routes are meaningful.
// Removed routes are not assumed coherent until the exact desired ledger.
func(g IntentGate)verifyPartialRetained(ctx context.Context,q PartialRemovalPlan,s discovery.Snapshot)(routeverify.Result,error){
 v,e:=routeverify.Verify(ctx,g.Runner,q.After.Projection,q.After.LAN.Interface,g.Target4,g.Target6)
 if e!=nil||!v.Complete||len(v.Devices)!=len(q.Scope.Retained){v.Complete=false;return v,fmt.Errorf("retained route proof incomplete: %v",e)}
 for _,d:=range v.Devices{
  var want,got []string
  for _,n:=range s.Neighbors{m,e:=normalizedMAC(n.MAC);if e!=nil{v.Complete=false;return v,e};if m==d.MAC{want=append(want,n.Address)}}
  for _,x:=range d.IPv6{got=append(got,x.Source)}
  sort.Strings(want);sort.Strings(got)
  if !reflect.DeepEqual(want,got){v.Complete=false;return v,fmt.Errorf("retained neighbor proof changed")}
 }
 return v,ctx.Err()
}

// InspectPendingPartialRemoval is read-only. It binds exact journal,
// committed side, native selection and phase/receipt shape under the
// control lock. Mixed rules prove retained paths only, never permission
// to persist or release. No existing executor consumes these records.
func(g IntentGate)InspectPendingPartialRemoval(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out PartialRemovalPendingInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""||digest==""{return out,fmt.Errorf("incomplete pending partial removal adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.EvidenceComplete=false;out.Routes.Complete=false;out.Routes.Removed.Complete=false;out.Routes.Retained.Complete=false}}()
 return g.inspectPendingPartialRemovalLocked(ctx,c,p,digest)
}

// Caller holds the shared control lock.
func(g IntentGate)inspectPendingPartialRemovalLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out PartialRemovalPendingInspection,err error){
 j,e:=c.Journal.Load();if e!=nil{return out,e};if j==nil{return out,fmt.Errorf("pending partial removal disappeared")}
 x,e:=control.RecordFingerprint(*j);if e!=nil{return out,e};if x!=digest{return out,fmt.Errorf("observed partial removal journal changed")}
 q,e:=DecodePartialRemoval(*j);if e!=nil{return out,e}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 fp,e:=p.Fingerprint();if e!=nil{return out,e};if fp!=q.Before.ProfileFingerprint||p.Name!=q.Before.Profile{return out,fmt.Errorf("partial removal profile changed")}
 st,e:=g.Store.Load(boot);if e!=nil{return out,e}
 side,e:=partialRemovalCommittedSide(*j,st);if e!=nil{return out,e}
 out.Phase=j.Phase;out.Mode=q.Scope.Mode;out.JournalFingerprint=x;out.CommittedSide=side
 read:=func()(control.PartialRemovalStageInspection,discovery.Snapshot,error){
  now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
  stage,e:=control.InspectPartialRemovalStage(ctx,g.Runner,*j);if e!=nil{return stage,s,e}
  if _,e=InspectPartialRemovalLedger(q,stage.Plan.Ledger);e!=nil{return stage,s,e}
  if e=partialRemovalNativeScope(q,s,now,stage.Plan.Ledger);e!=nil{return stage,s,e}
  a:=preflight.Audit(ctx,g.Runner,s,stage.Plan.Ledger,stage.Plan.Observed)
  if !a.Ready||!reflect.DeepEqual(a.LAN,q.Before.LAN){return stage,s,fmt.Errorf("partial removal native audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return stage,s,fmt.Errorf("legacy hooks: %v",v)}
  return stage,s,ctx.Err()
 }
 stage,s,e:=read();if e!=nil{return out,e}
 switch j.Phase{
 case "partial_prepare","partial_guard","partial_swap":
  out.ProofBoundary="before";out.Routes,e=g.verifyPartialRemovalRoutes(ctx,q,true,false)
 case "partial_rules":
  out.ProofBoundary="retained_only";out.Routes.Retained,e=g.verifyPartialRetained(ctx,q,s)
 default:
  out.ProofBoundary="after";out.Routes,e=g.verifyPartialRemovalRoutes(ctx,q,false,false)
 }
 if e!=nil{return out,e}
 if !out.Routes.Retained.Complete||out.ProofBoundary!="retained_only"&&!out.Routes.Complete{return out,fmt.Errorf("partial route evidence incomplete")}
 next,s2,e:=read();if e!=nil{return out,e}
 if s2.ObservedAt<s.ObservedAt||!reflect.DeepEqual(stage,next)||!samePartialNative(s,s2,q.Before){return out,fmt.Errorf("pending partial removal evidence changed")}
 boot,e=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e};if !reflect.DeepEqual(st,saved){return out,fmt.Errorf("partial committed record changed")}
 pending,e:=c.Journal.Load();if e!=nil{return out,e};if pending==nil{return out,fmt.Errorf("pending partial removal disappeared")}
 y,e:=control.RecordFingerprint(*pending);if e!=nil{return out,e};if y!=x{return out,fmt.Errorf("pending partial removal journal changed")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Stage=stage;out.EvidenceComplete=true
 return out,nil
}
