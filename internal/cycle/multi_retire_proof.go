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
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type ExpandedRetirementInspection struct {
 Record *control.Record `json:"record,omitempty"`
 Routes routeverify.RetirementResult `json:"routes"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// expandedNativeEvidence validates the whole native return scope against
// the immutable journal pair. At the two proof boundaries the reserved
// ledger must be exactly prior or empty, never a mixed recovery subset.
func expandedNativeEvidence(s discovery.Snapshot,a,b runtime.Record,now int64,before bool)error{
 ledger:=kernelrules.Ledger{}
 if before{ledger=a.Kernel.Ledger}
 return expandedNativeScope(s,a,b,now,ledger)
}

func expandedNativeScope(s discovery.Snapshot,a,b runtime.Record,now int64,ledger kernelrules.Ledger)error{
 if now<b.CommittedUnix||!freshIntent(s,now)||s.Inventory.IntentStatus!=inventory.IntentZero||len(s.Inventory.VPNRules)==0||len(s.Inventory.Hosts)!=0||s.IntentFingerprint!=b.IntentFingerprint{return fmt.Errorf("explicit zero intent or clock changed")}
 if !s.WAN4.ReadOK||!s.WAN4.Coverage||!s.WAN6.ReadOK||!s.WAN6.Coverage{return fmt.Errorf("native WAN route coverage unavailable")}
 l:=a.LAN
 if l.Interface!="br0"{return fmt.Errorf("unsupported retirement LAN")}
 v4,e:=preflight.ConnectedPrefixes(s.WAN4.Raw,l.Interface,true);if e!=nil{return e}
 v6,e:=preflight.ConnectedPrefixes(s.WAN6.Raw,l.Interface,false);if e!=nil{return e}
 if len(v4)==0||len(v6)==0||!reflect.DeepEqual(v4,l.Local4)||!reflect.DeepEqual(v6,l.Local6){return fmt.Errorf("retirement LAN changed")}
 if e=ledger.Verify(s.Rules4,s.Rules6);e!=nil{return e}
 for _,h:=range a.Kernel.Assignments{
  if e=nativeReturnIdentity(s,h);e!=nil{return fmt.Errorf("host %s: %w",h.IP,e)}
  if e=nativeReturnScope(s,h,l);e!=nil{return fmt.Errorf("host %s: %w",h.IP,e)}
 }
 return nil
}

func affectedNeighborKeys(s discovery.Snapshot,a runtime.Record)[]string{
 wanted:=map[string]bool{}
 for _,h:=range a.Kernel.Assignments{m,_:=normalizedMAC(h.MAC);wanted[m]=true}
 var out []string
 for _,n:=range s.Neighbors{m,e:=normalizedMAC(n.MAC);if e==nil&&wanted[m]{out=append(out,m+"/"+n.Address)}}
 sort.Strings(out)
 return out
}

// proveExpandedRetirementRoutes is read-only; its caller owns the control
// lock and independently verifies the committed side and chain ownership.
// It binds the all-host simulations to fresh native observations on both
// sides. The firmware is not locked, so this is bounded evidence only.
func(g IntentGate)proveExpandedRetirementRoutes(ctx context.Context,r control.Record,before bool)(routeverify.RetirementResult,error){
 return g.verifyExpandedRetirementRoutes(ctx,r,before,false)
}

// proveExpandedRestoredRoutes is for the restored rollback boundary only.
// Committed side, guards and chain order are independently proven by the
// eventual typed controller gate. No forward-only rollback is admitted.
func(g IntentGate)proveExpandedRestoredRoutes(ctx context.Context,r control.Record)(routeverify.RetirementResult,error){
 if r.RetirementMode!=control.RetirementRestorable{return routeverify.RetirementResult{},fmt.Errorf("restorable retirement mode required")}
 switch r.Phase{
 case "retire_rollback","retire_rollback_release","retire_rollback_cleanup":
 default:return routeverify.RetirementResult{},fmt.Errorf("restored route proof requires rollback phase")
 }
 return g.verifyExpandedRetirementRoutes(ctx,r,true,true)
}
func(g IntentGate)verifyExpandedRetirementRoutes(ctx context.Context,r control.Record,before,restored bool)(out routeverify.RetirementResult,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Target4==""||g.Target6==""{return out,fmt.Errorf("incomplete retirement route adapters")}
 a,b,e:=DecodeExpandedRetirement(r);if e!=nil{return out,e}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=a.BootID{return out,runtime.ErrDifferentBoot}
 now:=g.Clock().Unix()
 s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if e=expandedNativeEvidence(s,a,b,now,before);e!=nil{return out,e}
 scope,e:=ClassifyRetirementPrior(a);if e!=nil{return out,e}
 ds:=[]routeverify.RetirementDevice{}
 for _,h:=range scope.Hosts{
  d:=routeverify.RetirementDevice{IP:h.Assignment.IP,MAC:h.Assignment.MAC,PriorDestination:h.Assignment.Destination,PriorIPv4Egress:a.Projection.IPv4ExpectedEgress[h.Assignment.IP],OwnedIPv4Overlay:h.OwnedIPv4Overlay}
  for _,v:=range a.Projection.IPv6Targets{if v.IPv4==d.IP{d.PriorIPv6Egress=v.Egress;d.PriorMark=v.Mark;break}}
  ds=append(ds,d)
 }
 if restored{
  out,e=routeverify.VerifyRestoredRetirement(ctx,g.Runner,a.LAN.Interface,g.Target4,g.Target6,s.WAN4.Interface,s.WAN6.Interface,ds,s.Neighbors)
 }else{
  out,e=routeverify.VerifyRetirement(ctx,g.Runner,a.LAN.Interface,g.Target4,g.Target6,s.WAN4.Interface,s.WAN6.Interface,ds,s.Neighbors,before)
 }
 if e!=nil{return out,e}
 if !out.Complete{return out,fmt.Errorf("all-host retirement route proof incomplete")}
 // Never retain a complete flag when subsequent evidence fails.
 out.Complete=false
 nextNow:=g.Clock().Unix()
 next:=discovery.Read(ctx,g.Runner,g.Files,nextNow)
 if nextNow<now{return out,fmt.Errorf("retirement clock regressed")}
 if e=expandedNativeEvidence(next,a,b,nextNow,before);e!=nil{return out,e}
 if s.IntentFingerprint!=next.IntentFingerprint||s.Rules4!=next.Rules4||s.Rules6!=next.Rules6||!reflect.DeepEqual(s.WAN4,next.WAN4)||!reflect.DeepEqual(s.WAN6,next.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,a),affectedNeighborKeys(next,a)){return out,fmt.Errorf("native evidence changed during retirement proof")}
 boot,e=runtime.BootID(g.Files);if e!=nil{return out,e};if boot!=a.BootID{return out,runtime.ErrDifferentBoot}
 if e=ctx.Err();e!=nil{return out,e}
 out.Complete=true
 return out,nil
}

// InspectExpandedRetirement serializes a read-only preparation with Nexus
// writers and refuses any pending journal. It performs exact prior drift,
// native/legacy audit, and per-host route proof. It does not persist the
// proposal or authorize any writer; a future executor must revalidate it.
func(g IntentGate)InspectExpandedRetirement(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(out ExpandedRetirementInspection,err error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""||c.Journal.Path==""{return out,fmt.Errorf("incomplete expanded retirement adapters")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release());if err!=nil{out.Record=nil;out.Routes.Complete=false}}()
 return g.inspectExpandedRetirementLocked(ctx,c,p)
}

// Only call while the common control lock is held.
func(g IntentGate)inspectExpandedRetirementLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(out ExpandedRetirementInspection,err error){
 defer func(){if err!=nil{out.Record=nil;out.Routes.Complete=false}}()
 j,e:=c.Journal.Load();if e!=nil||j!=nil{return out,errors.Join(control.ErrRecoveryRequired,e)}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 a,e:=g.Store.Load(boot);if e!=nil{return out,e};if a==nil{return out,fmt.Errorf("committed prior missing")}
 audit:=func(s discovery.Snapshot)error{
  d:=drift.Read(ctx,g.Runner,a.Kernel.Ledger,a.Kernel.Chains)
  if d.Classification!="intact"{return fmt.Errorf("prior retirement chain or ledger drift: %s",d.Classification)}
  v:=preflight.Audit(ctx,g.Runner,s,a.Kernel.Ledger,a.Kernel.Chains)
  if !v.Ready||!reflect.DeepEqual(v.LAN,a.LAN){return fmt.Errorf("retirement native audit: %v",v.Issues)}
  if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
  return nil
 }
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 q,e:=PrepareExpandedIdleRelease(p,boot,*a,s,a.LAN,now);if e!=nil{return out,e}
 if e=audit(s);e!=nil{return out,e}
 r,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{return out,e}
 out.Routes,e=g.proveExpandedRetirementRoutes(ctx,r,true);if e!=nil{return out,e}
 nextNow:=g.Clock().Unix();next:=discovery.Read(ctx,g.Runner,g.Files,nextNow)
 if e=expandedNativeEvidence(next,q.Before,q.After,nextNow,true);e!=nil{return out,e}
 if nextNow<now||s.IntentFingerprint!=next.IntentFingerprint||s.Rules4!=next.Rules4||s.Rules6!=next.Rules6||!reflect.DeepEqual(s.WAN4,next.WAN4)||!reflect.DeepEqual(s.WAN6,next.WAN6)||!reflect.DeepEqual(affectedNeighborKeys(s,*a),affectedNeighborKeys(next,*a)){return out,fmt.Errorf("retirement evidence changed during inspection")}
 if e=audit(next);e!=nil{return out,e}
 b,e:=runtime.BootID(g.Files);if e!=nil{return out,e};if b!=boot{return out,runtime.ErrDifferentBoot}
 saved,e:=g.Store.Load(boot);if e!=nil{return out,e}
 pending,e:=c.Journal.Load();if e!=nil{return out,e}
 if !reflect.DeepEqual(saved,a)||pending!=nil{return out,fmt.Errorf("committed state or journal changed during retirement inspection")}
 if e=ctx.Err();e!=nil{return out,e}
 out.Record=&r
 return out,nil
}
