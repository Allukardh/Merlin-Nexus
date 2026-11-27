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

type InitialAbortInspection struct{
 Plan *InitialAbortPlan `json:"plan,omitempty"`
 Record *control.Record `json:"record,omitempty"`
 Stage control.InitialAbortStageInspection `json:"stage"`
 Routes routeverify.RetirementResult `json:"routes"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// InspectInitialAbort is explicit and read-only. It requires the exact
// observed original journal, and never persists or modifies activation
// evidence. Native route simulations use mark zero, not the abandoned VPN
// target. A future executor must independently prove the empty ledger and
// detached final chains before releasing either guard.
func(g IntentGate)InspectInitialAbort(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out InitialAbortInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""||digest==""{return out,fmt.Errorf("incomplete initial abort observation")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.Plan=nil;out.Record=nil;out.Routes.Complete=false}}()
 return g.inspectInitialAbortLocked(ctx,c,p,digest)
}

// Caller holds the shared control lock.
func(g IntentGate)inspectInitialAbortLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(out InitialAbortInspection,err error){
 j,e:=c.Journal.Load();if e!=nil{return out,e};if j==nil{return out,fmt.Errorf("original activation disappeared")}
 x,e:=control.RecordFingerprint(*j);if e!=nil{return out,e};if x!=digest{return out,fmt.Errorf("observed activation journal changed")}
 if !control.GuardedInitialAbortPhase(j.Phase)||j.Activation==nil||j.Identity==nil{return out,fmt.Errorf("initial abort phase not eligible")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e}
 _,target,e:=decodeInitial(*j,j.Identity.BeforeAbsent);if e!=nil{return out,e}
 read:=func()(InitialAbortPlan,control.InitialAbortStageInspection,discovery.Snapshot,error){
  now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
  q,e:=PrepareInitialAbort(p,boot,prior,*j,s,target.LAN,now)
  if e!=nil{return q,control.InitialAbortStageInspection{},s,e}
  stage,e:=control.InspectInitialAbortStage(ctx,g.Runner,*j);if e!=nil{return q,stage,s,e}
  if !reflect.DeepEqual(q.LiveLedger,stage.Plan.Ledger){return q,stage,s,fmt.Errorf("initial abort live ledger changed")}
  a:=preflight.Audit(ctx,g.Runner,s,stage.Plan.Ledger,stage.Plan.Observed)
  if !a.Ready||!reflect.DeepEqual(a.LAN,q.LAN){return q,stage,s,fmt.Errorf("initial abort native audit: %v",a.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return q,stage,s,fmt.Errorf("legacy hooks: %v",v)}
  return q,stage,s,ctx.Err()
 }
 q,stage,s,e:=read();if e!=nil{return out,e}
 ds:=make([]routeverify.NativeReturnDevice,0,len(q.Hosts))
 for _,h:=range q.Hosts{ds=append(ds,routeverify.NativeReturnDevice{IP:h.IP,MAC:h.MAC})}
 out.Routes,e=routeverify.VerifyNativeMainAll(ctx,g.Runner,q.LAN.Interface,g.Target4,g.Target6,s.WAN4.Interface,s.WAN6.Interface,ds,s.Neighbors)
 if e!=nil{return out,e}
 if !out.Routes.Complete{return out,fmt.Errorf("initial abort native route proof incomplete")}
 out.Routes.Complete=false
 q2,stage2,s2,e:=read();if e!=nil{return out,e}
 if s2.ObservedAt<s.ObservedAt||!reflect.DeepEqual(q,q2)||!reflect.DeepEqual(stage,stage2)||s.Rules4!=s2.Rules4||s.Rules6!=s2.Rules6||!reflect.DeepEqual(s.WAN4,s2.WAN4)||!reflect.DeepEqual(s.WAN6,s2.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,target),affectedNeighborKeys(s2,target)){return out,fmt.Errorf("initial abort evidence changed during proof")}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e};if !reflect.DeepEqual(saved,prior){return out,fmt.Errorf("initial abort prior changed")}
 pending,e:=c.Journal.Load();if e!=nil{return out,e};if pending==nil{return out,fmt.Errorf("original activation disappeared")}
 y,e:=control.RecordFingerprint(*pending);if e!=nil{return out,e};if x!=y{return out,fmt.Errorf("original activation changed during inspection")}
 if e=ctx.Err();e!=nil{return out,e}
 r,e:=initialAbortRecord(*j,q,stage);if e!=nil{return out,e}
 out.Plan=&q;out.Record=&r;out.Stage=stage;out.Routes.Complete=true
 return out,nil
}
