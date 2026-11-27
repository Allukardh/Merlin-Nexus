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
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type PartialRemovalInspection struct{
 Plan *PartialRemovalPlan `json:"plan,omitempty"`
 Record *control.Record `json:"record,omitempty"`
 Routes routeverify.PartialRemovalResult `json:"routes"`
 ApplyEnabled bool `json:"apply_enabled"`
}

func validatePartialRemovalPlan(q PartialRemovalPlan)error{
 keep:=map[string]bool{}
 for _,v:=range q.After.Kernel.Assignments{if keep[v.IP]{return fmt.Errorf("duplicate retained assignment")};keep[v.IP]=true}
 want,e:=partialRemovalPair(q.Before,keep,q.After.IntentFingerprint,q.After.CommittedUnix);if e!=nil{return e}
 if !reflect.DeepEqual(q,want){return fmt.Errorf("noncanonical partial removal proposal")}
 return nil
}

func samePartialNative(a,b discovery.Snapshot,prior runtime.Record)bool{
 return a.IntentFingerprint==b.IntentFingerprint&&a.Rules4==b.Rules4&&a.Rules6==b.Rules6&&reflect.DeepEqual(a.WAN4,b.WAN4)&&reflect.DeepEqual(a.WAN6,b.WAN6)&&reflect.DeepEqual(affectedNeighborKeys(a,prior),affectedNeighborKeys(b,prior))
}

// verifyPartialRemovalRoutes is a route/native-evidence helper, not a
// chain or committed-state authorization. Caller owns the control lock
// and independently validates exact stage shape and committed side.
func(g IntentGate)verifyPartialRemovalRoutes(ctx context.Context,q PartialRemovalPlan,before,restored bool)(out routeverify.PartialRemovalResult,err error){
 defer func(){if err!=nil{out.Complete=false;out.Removed.Complete=false;out.Retained.Complete=false}}()
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Target4==""||g.Target6==""{return out,fmt.Errorf("incomplete partial removal route adapters")}
 if e:=validatePartialRemovalPlan(q);e!=nil{return out,e}
 if restored&&(!before||q.Scope.Mode!=RetirementRestorable){return out,fmt.Errorf("partial removal is not restorable")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 ledger:=q.After.Kernel.Ledger;if before{ledger=q.Before.Kernel.Ledger}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if e=partialRemovalNativeScope(q,s,now,ledger);e!=nil{return out,e}
 var ds []routeverify.RetirementDevice
 for _,h:=range q.Scope.Removed{
  v:=h.Assignment
  d:=routeverify.RetirementDevice{IP:v.IP,MAC:v.MAC,PriorDestination:v.Destination,PriorIPv4Egress:q.Before.Projection.IPv4ExpectedEgress[v.IP],OwnedIPv4Overlay:h.OwnedIPv4Overlay}
  for _,t:=range q.Before.Projection.IPv6Targets{if t.IPv4==v.IP{d.PriorIPv6Egress=t.Egress;d.PriorMark=t.Mark;break}}
  ds=append(ds,d)
 }
 out,e=routeverify.VerifyPartialRemoval(ctx,g.Runner,q.Before.LAN,g.Target4,g.Target6,s.WAN4.Interface,s.WAN6.Interface,ds,q.After.Projection,s.Neighbors,before,restored)
 if e!=nil{return out,e}
 if !out.Complete{return out,fmt.Errorf("removed or retained host route proof incomplete")}
 nextNow:=g.Clock().Unix();next:=discovery.Read(ctx,g.Runner,g.Files,nextNow)
 if nextNow<now||!samePartialNative(s,next,q.Before){return out,fmt.Errorf("partial removal native evidence changed during proof")}
 if e=partialRemovalNativeScope(q,next,nextNow,ledger);e!=nil{return out,e}
 boot,e=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=q.Before.BootID{return out,runtime.ErrDifferentBoot}
 return out,ctx.Err()
}

// InspectPartialRemoval observes a stable prior, exact new native scope
// and independent all-host route proof. It does not write a journal or
// authorize execution. No new quality sample is taken.
func(g IntentGate)InspectPartialRemoval(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(out PartialRemovalInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return out,fmt.Errorf("incomplete partial removal adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.Plan=nil;out.Record=nil;out.Routes.Complete=false;out.Routes.Removed.Complete=false;out.Routes.Retained.Complete=false}}()
 return g.inspectPartialRemovalLocked(ctx,c,p)
}

// Caller holds the shared control lock.
func(g IntentGate)inspectPartialRemovalLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(out PartialRemovalInspection,err error){
 j,e:=c.Journal.Load();if e!=nil||j!=nil{return out,errors.Join(control.ErrRecoveryRequired,e)}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 a,e:=g.Store.Load(boot);if e!=nil{return out,e};if a==nil{return out,fmt.Errorf("active prior missing")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 q,e:=PreparePartialRemoval(p,boot,*a,s,a.LAN,now);if e!=nil{return out,e}
 audit:=func(s discovery.Snapshot)error{
  d:=drift.Read(ctx,g.Runner,a.Kernel.Ledger,a.Kernel.Chains)
  if d.Classification!="intact"{return fmt.Errorf("partial removal prior drift: %s",d.Classification)}
  x:=preflight.Audit(ctx,g.Runner,s,a.Kernel.Ledger,a.Kernel.Chains)
  if !x.Ready||!reflect.DeepEqual(x.LAN,a.LAN){return fmt.Errorf("partial removal native audit: %v",x.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
  return ctx.Err()
 }
 if e=audit(s);e!=nil{return out,e}
 out.Routes,e=g.verifyPartialRemovalRoutes(ctx,q,true,false);if e!=nil{return out,e}
 nextNow:=g.Clock().Unix();next:=discovery.Read(ctx,g.Runner,g.Files,nextNow)
 if nextNow<now||!samePartialNative(s,next,*a){return out,fmt.Errorf("partial removal evidence changed during inspection")}
 if e=partialRemovalNativeScope(q,next,nextNow,a.Kernel.Ledger);e!=nil{return out,e}
 if e=audit(next);e!=nil{return out,e}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e}
 pending,e:=c.Journal.Load();if e!=nil{return out,e}
 if !reflect.DeepEqual(saved,a)||pending!=nil{return out,fmt.Errorf("partial removal committed state or journal changed")}
 if e=ctx.Err();e!=nil{return out,e}
 r,e:=PartialRemovalRecord(q);if e!=nil{return out,e}
 out.Plan=&q;out.Record=&r
 return out,nil
}
