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
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type PendingInitialAbortInspection struct{
 Phase string `json:"phase,omitempty"`
 Fingerprint string `json:"fingerprint,omitempty"`
 PriorAbsent bool `json:"prior_absent"`
 Stage control.InitialAbortStageInspection `json:"stage"`
 Routes routeverify.RetirementResult `json:"routes"`
 NativeProofRequired bool `json:"native_proof_required"`
 EvidenceComplete bool `json:"evidence_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// InspectPendingInitialAbort repeats the canonical state and native audit
// under the shared writer lock. In the coherent empty-ledger phases it
// additionally proves native routes for every host. Earlier phases expose
// structural evidence only. No execution or state persistence.
func(g IntentGate)InspectPendingInitialAbort(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out PendingInitialAbortInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""||digest==""{return out,fmt.Errorf("incomplete pending initial abort observation")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.EvidenceComplete=false;out.Routes.Complete=false}}()
 return g.inspectPendingInitialAbortLocked(ctx,c,p,digest)
}

// Caller holds the shared control lock.
func(g IntentGate)inspectPendingInitialAbortLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out PendingInitialAbortInspection,err error){
 j,e:=c.Journal.Load();if e!=nil{return out,e};if j==nil{return out,fmt.Errorf("pending initial abort disappeared")}
 x,e:=control.RecordFingerprint(*j);if e!=nil{return out,e};if x!=digest{return out,fmt.Errorf("observed initial abort journal changed")}
 q,e:=DecodeInitialAbort(*j);if e!=nil{return out,e}
 b:=q.Abandoned
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=b.BootID{return out,runtime.ErrDifferentBoot}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if fp!=b.ProfileFingerprint||p.Name!=b.Profile{return out,fmt.Errorf("initial abort profile changed")}
 state:=func()error{
  st,e:=g.Store.Load(boot);if e!=nil{return e}
  if !reflect.DeepEqual(st,q.Prior){return fmt.Errorf("initial abort prior changed")}
  return ctx.Err()
 }
 if e=state();e!=nil{return out,e}
 out.Phase=j.Phase;out.Fingerprint=x;out.PriorAbsent=q.Prior==nil
 read:=func()(control.InitialAbortStageInspection,discovery.Snapshot,error){
  now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
  stage,e:=control.InspectPendingInitialAbortStage(ctx,g.Runner,*j);if e!=nil{return stage,s,e}
  if e=nativeZeroScope(s,b.Kernel.Assignments,b.LAN,q.ZeroFingerprint,b.CommittedUnix,now,stage.Plan.Ledger);e!=nil{return stage,s,e}
  a:=preflight.Audit(ctx,g.Runner,s,stage.Plan.Ledger,stage.Plan.Observed)
  if !a.Ready||!reflect.DeepEqual(a.LAN,b.LAN){return stage,s,fmt.Errorf("initial abort native audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return stage,s,fmt.Errorf("legacy hooks: %v",v)}
  return stage,s,ctx.Err()
 }
 stage,s,e:=read();if e!=nil{return out,e}
 switch j.Phase{
 case "activate_abort_verify","activate_abort_release","activate_abort_cleanup":
  out.NativeProofRequired=true
  ds:=make([]routeverify.NativeReturnDevice,0,len(b.Kernel.Assignments))
  for _,h:=range b.Kernel.Assignments{ds=append(ds,routeverify.NativeReturnDevice{IP:h.IP,MAC:h.MAC})}
  out.Routes,e=routeverify.VerifyNativeMainAll(ctx,g.Runner,b.LAN.Interface,g.Target4,g.Target6,s.WAN4.Interface,s.WAN6.Interface,ds,s.Neighbors)
  if e!=nil{return out,e}
  if !out.Routes.Complete{return out,fmt.Errorf("pending initial abort native route proof incomplete")}
  out.Routes.Complete=false
 }
 stage2,s2,e:=read();if e!=nil{return out,e}
 if s2.ObservedAt<s.ObservedAt||!reflect.DeepEqual(stage,stage2)||s.Rules4!=s2.Rules4||s.Rules6!=s2.Rules6||!reflect.DeepEqual(s.WAN4,s2.WAN4)||!reflect.DeepEqual(s.WAN6,s2.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,b),affectedNeighborKeys(s2,b)){return out,fmt.Errorf("pending initial abort evidence changed")}
 boot2,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot2!=boot{return out,runtime.ErrDifferentBoot}
 if e=state();e!=nil{return out,e}
 next,e:=c.Journal.Load();if e!=nil{return out,e};if next==nil{return out,fmt.Errorf("pending initial abort disappeared")}
 y,e:=control.RecordFingerprint(*next);if e!=nil{return out,e};if y!=x{return out,fmt.Errorf("pending initial abort journal changed")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Stage=stage;out.EvidenceComplete=true
 out.Routes.Complete=out.NativeProofRequired
 return out,nil
}
