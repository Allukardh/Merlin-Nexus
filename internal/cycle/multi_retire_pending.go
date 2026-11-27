package cycle

import(
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type ExpandedRetirementPendingInspection struct{
 Phase string `json:"phase,omitempty"`
 Mode control.RetirementMode `json:"mode,omitempty"`
 JournalFingerprint string `json:"journal_fingerprint,omitempty"`
 CommittedSide string `json:"committed_side,omitempty"`
 Live control.RetirementStageInspection `json:"live"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// expandedRetirementCommittedSide is pure phase/identity validation. In
// persist either side is possible (crash after saving before phase update).
// Rollback phases and every earlier forward phase require the prior side.
func expandedRetirementCommittedSide(r control.Record,st *runtime.Record)(string,error){
 if st==nil||r.Identity==nil{return "",fmt.Errorf("committed retirement state missing")}
 if st.BootID!=r.Identity.BootID{return "",runtime.ErrDifferentBoot}
 x,e:=runtime.Digest(*st);if e!=nil{return "",e}
 switch r.Phase{
 case "retire_release","retire_cleanup":
  if x==r.Identity.AfterDigest{return "after",nil}
 case "retire_persist":
  if x==r.Identity.BeforeDigest{return "before",nil};if x==r.Identity.AfterDigest{return "after",nil}
 default:
  if x==r.Identity.BeforeDigest{return "before",nil}
 }
 return "",fmt.Errorf("committed side incompatible with retirement phase")
}

// InspectPendingExpandedRetirement proves bounded structural and native
// evidence for a pending explicit retirement. It does not simulate routes,
// resume, persist, detach, clear, or authorize any write. Route proof at
// coherent boundaries remains a separate prerequisite. The digest must
// refer to the exact validated journal observed by the caller.
func(g IntentGate)InspectPendingExpandedRetirement(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out ExpandedRetirementPendingInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Store.Path==""||c.Journal.Path==""||digest==""{return out,fmt.Errorf("incomplete pending retirement evidence")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.EvidenceComplete=false}}()
 fail:=func(e error)(ExpandedRetirementPendingInspection,error){return out,errors.Join(control.ErrRecoveryRequired,e)}
 j,e:=c.Journal.Load();if e!=nil{return fail(e)};if j==nil{return fail(fmt.Errorf("observed retirement disappeared"))}
 x,e:=control.RecordFingerprint(*j);if e!=nil{return fail(e)}
 if x!=digest{return fail(fmt.Errorf("observed retirement journal changed"))}
 a,b,e:=DecodeExpandedRetirement(*j);if e!=nil{return fail(e)}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return fail(e)};if boot!=a.BootID{return fail(runtime.ErrDifferentBoot)}
 fp,e:=p.Fingerprint();if e!=nil{return fail(e)}
 if fp!=a.ProfileFingerprint||p.Name!=a.Profile{return fail(fmt.Errorf("retirement profile changed"))}
 st,e:=g.Store.Load(boot);if e!=nil{return fail(e)}
 side,e:=expandedRetirementCommittedSide(*j,st);if e!=nil{return fail(e)}
 out.Phase=j.Phase;out.Mode=j.RetirementMode;out.JournalFingerprint=x;out.CommittedSide=side
 read:=func()(control.RetirementStageInspection,discovery.Snapshot,error){
  var empty control.RetirementStageInspection
  now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
  live,e:=control.InspectExpandedRetirementStage(ctx,g.Runner,*j);if e!=nil{return empty,s,e}
  if e=expandedNativeScope(s,a,b,now,live.Plan.Ledger);e!=nil{return empty,s,e}
  audit:=preflight.Audit(ctx,g.Runner,s,live.Plan.Ledger,live.Plan.Observed)
  if !audit.Ready||!reflect.DeepEqual(audit.LAN,b.LAN){return empty,s,fmt.Errorf("pending retirement native audit: %v",audit.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return empty,s,fmt.Errorf("legacy hooks: %v",v)}
  return live,s,ctx.Err()
 }
 live,s,e:=read();if e!=nil{return fail(e)}
 next,s2,e:=read();if e!=nil{return fail(e)}
 if s2.ObservedAt<s.ObservedAt||!reflect.DeepEqual(live,next)||s.IntentFingerprint!=s2.IntentFingerprint||s.Rules4!=s2.Rules4||s.Rules6!=s2.Rules6||!reflect.DeepEqual(s.WAN4,s2.WAN4)||!reflect.DeepEqual(s.WAN6,s2.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,a),affectedNeighborKeys(s2,a)){return fail(fmt.Errorf("pending retirement evidence changed during inspection"))}
 boot,e=runtime.BootID(g.Files);if e!=nil{return fail(e)};if boot!=a.BootID{return fail(runtime.ErrDifferentBoot)}
 saved,e:=g.Store.Load(boot);if e!=nil{return fail(e)}
 pending,e:=c.Journal.Load();if e!=nil{return fail(e)};if pending==nil{return fail(fmt.Errorf("pending retirement disappeared"))}
 y,e:=control.RecordFingerprint(*pending);if e!=nil{return fail(e)}
 if y!=x||!reflect.DeepEqual(st,saved){return fail(fmt.Errorf("pending journal or committed state changed during inspection"))}
 if e=ctx.Err();e!=nil{return fail(e)}
 out.Live=live;out.EvidenceComplete=true
 return out,nil
}
