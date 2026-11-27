package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type StableResult struct{
 Action string `json:"action"`
 Complete bool `json:"complete"`
}
// ExecuteStable binds the existing adaptive planner to the actual prior
// digest and specialist observer. Bootstrap and intent changes cannot
// enter this path. Measurement is supplied by the caller outside lock.
func(g IntentGate)ExecuteStable(ctx context.Context,c control.Controller,p config.AdaptiveProfile,sample health.Sample,expected LifecycleInspection)(out StableResult,err error){
 if g.Target4==""||g.Target6==""||expected.Proposal.Action!="plan_cycle"||expected.PendingPhase!=""||expected.CommittedDigest==""{return out,fmt.Errorf("stable cycle evidence required")}
 i,e:=g.MetadataGate.InspectLifecycle(ctx,c,p);if e!=nil{return out,e}
 if !reflect.DeepEqual(i,expected){return out,fmt.Errorf("stable cycle observation changed")}
 prior,e:=g.Store.Load(i.BootID);if e!=nil{return out,e};if prior==nil||prior.Idle||prior.Kernel.Slot==""{return out,fmt.Errorf("established policy required")}
 digest,e:=runtime.Digest(*prior);if e!=nil{return out,e};if digest!=i.CommittedDigest{return out,fmt.Errorf("prior digest changed")}
 now:=g.Clock().Unix()
 s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=i.IntentFingerprint{return out,fmt.Errorf("stable native intent changed")}
 for _,h:=range s.Inventory.Hosts{if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return out,e}}
 q,e:=Prepare(p,i.BootID,prior,sample,s,prior.LAN,now);if e!=nil{return out,e}
 out.Action=q.Action
 if q.After==nil{return out,fmt.Errorf("stable cycle not verified")}
 o:=&observer.Observer{Runner:g.Runner,Files:g.Files,Store:g.Store,Hooks:g.Hooks,Clock:g.Clock,Before:q.Before,After:*q.After,Sample:sample,Profile:p,Target4:g.Target4,Target6:g.Target6}
 switch q.Action{
 case "state_only":if e=CommitStateOnly(ctx,c,o,q);e!=nil{return out,e};out.Complete=true
 case "switch":
  req,e:=q.Request();if e!=nil{return out,e}
  v,e:=kernelbackend.Run(ctx,c,g.Runner,firewall.Driver{Runner:g.Runner},o,req)
  if e!=nil{return out,e}
  out.Complete=v.Committed&&!v.RecoveryRequired&&!v.GuardMayRemain
 default:return out,fmt.Errorf("unsupported stable action %s",q.Action)
 }
 return out,nil
}
