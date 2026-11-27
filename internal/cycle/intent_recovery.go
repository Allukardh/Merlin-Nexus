package cycle

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/ipv6"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type intentRecovery struct{g IntentGate}
func(g IntentGate)Recover(ctx context.Context,c control.Controller)(control.RecoveryResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return control.RecoveryResult{},fmt.Errorf("incomplete intent recovery adapters")}
 return c.RecoverIntent(ctx,g.Runner,intentRecovery{g})
}
func(t intentRecovery)load(ctx context.Context,r control.Record)(*runtime.Record,error){
 if e:=ctx.Err();e!=nil{return nil,e}
 if r.Identity==nil||r.Identity.BeforeAbsent||r.Firewall==nil||r.Transition.PreviousIntentFingerprint==""{return nil,fmt.Errorf("changed-intent evidence missing")}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return nil,e}
 if boot!=r.Identity.BootID{return nil,runtime.ErrDifferentBoot}
 st,e:=t.g.Store.Load(boot);if e!=nil{return nil,e}
 if st==nil||st.Kernel.Slot==""||st.ProfileFingerprint==""||st.CommittedUnix>t.g.Clock().Unix(){return nil,fmt.Errorf("committed intent unavailable")}
 return st,nil
}
func(t intentRecovery)Identify(ctx context.Context,r control.Record)(control.RecoverySide,error){
 st,e:=t.load(ctx,r);if e!=nil{return "",e}
 digest,e:=runtime.Digest(*st);if e!=nil{return "",e}
 if digest==r.Identity.BeforeDigest&&st.IntentFingerprint==r.Transition.PreviousIntentFingerprint&&reflect.DeepEqual(st.Kernel.Assignments,r.Transition.Previous)&&reflect.DeepEqual(st.Kernel.Ledger,r.Before)&&reflect.DeepEqual(st.Kernel.Chains,r.Firewall.Before){return control.BeforeSide,nil}
 if digest==r.Identity.AfterDigest&&st.IntentFingerprint==r.Transition.IntentFingerprint&&reflect.DeepEqual(st.Kernel.Assignments,r.Transition.Desired)&&reflect.DeepEqual(st.Kernel.Ledger,r.After)&&reflect.DeepEqual(st.Kernel.Chains,r.Firewall.After.Final){return control.AfterSide,nil}
 return "",fmt.Errorf("committed state does not match journal side")
}
func fromAssignments(a []routing.Assignment,ledger kernelrules.Ledger,s discovery.Snapshot)(routing.KernelProjection,error){
 q:=routing.KernelProjection{IPv4ExpectedEgress:map[string]string{},IPv4Overrides:map[string]string{}}
 var hosts []inventory.Host
 for _,v:=range a{
  hosts=append(hosts,inventory.Host{IPv4:v.IP,MAC:v.MAC,Interface:v.Destination})
  egress:=v.Destination;if egress=="wan"{egress=s.WAN4.Interface}
  q.IPv4ExpectedEgress[v.IP]=egress
 }
 var e error
 q.IPv6Targets,e=ipv6.BuildEffectiveTargets(hosts,s.WAN6.Interface);if e!=nil{return q,e}
 // The prior overlay may be redundant under the new native preference.
 // Reconstruct it only from the exact old ledger, never from inference.
 q.IPv4Overrides=map[string]string{}
 for _,v:=range ledger.IPv4{q.IPv4Overrides[v.Source]=v.Table}
 l,e:=kernelrules.Build(q,ledger);if e!=nil{return q,e}
 if !reflect.DeepEqual(l,ledger){return q,fmt.Errorf("journal projection/ledger mismatch")}
 return q,nil
}
func projectionEqual(a,b routing.KernelProjection)bool{
 if !reflect.DeepEqual(a.IPv4Overrides,b.IPv4Overrides)||!reflect.DeepEqual(a.IPv4ExpectedEgress,b.IPv4ExpectedEgress)||len(a.IPv6Targets)!=len(b.IPv6Targets){return false}
 for _,v:=range a.IPv6Targets{found:=false;for _,w:=range b.IPv6Targets{if v==w{found=true;break}};if !found{return false}}
 return true
}
func(t intentRecovery)VerifyNative(ctx context.Context,r control.Record,p control.DetachedPlan)error{
 st,e:=t.load(ctx,r);if e!=nil{return e}
 s:=discovery.Read(ctx,t.g.Runner,t.g.Files,t.g.Clock().Unix())
 if !s.ObservationComplete||s.IntentFingerprint!=r.Transition.IntentFingerprint{return fmt.Errorf("new native intent changed")}
 audit:=preflight.Audit(ctx,t.g.Runner,s,p.Ledger,p.Observed)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,st.LAN){return fmt.Errorf("native recovery audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 old,next:=byIP(r.Transition.Previous),byIP(r.Transition.Desired)
 if len(old)!=len(r.Transition.Previous)||len(next)!=len(r.Transition.Desired)||len(next)!=len(s.Inventory.Hosts)||len(old)==0||len(next)==0{return fmt.Errorf("invalid recovery host coverage")}
 base:=map[string]string{}
 for _,h:=range s.Inventory.Hosts{
  a,ok:=next[h.IPv4];m,e:=normalizedMAC(h.MAC)
  if e!=nil||!ok||m!=a.MAC||base[h.IPv4]!=""{return fmt.Errorf("native host identity changed")}
  base[h.IPv4]=h.Interface
  if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return e}
 }
 for ip,a:=range old{if b,ok:=next[ip];ok&&a.MAC!=b.MAC{return fmt.Errorf("recovery scope excludes identity change")}}
 before,e:=fromAssignments(r.Transition.Previous,r.Before,s);if e!=nil{return e}
 after,e:=fromAssignments(r.Transition.Desired,r.After,s);if e!=nil{return e}
 canonical,e:=kernelrules.Build(after,r.Before);if e!=nil||!reflect.DeepEqual(canonical,r.After){return fmt.Errorf("noncanonical new rule allocation")}
 // Rules shared by both sides cannot have disappeared as part of this
 // transaction. Restoring them could touch an unguarded retained host.
 for _,v:=range []struct{old,next,live []kernelrules.Rule}{{r.Before.IPv4,r.After.IPv4,p.Ledger.IPv4},{r.Before.IPv6,r.After.IPv6,p.Ledger.IPv6}}{
  shared:=map[kernelrules.Rule]bool{};for _,x:=range v.next{shared[x]=true}
  present:=map[kernelrules.Rule]bool{};for _,x:=range v.live{present[x]=true}
  for _,x:=range v.old{if shared[x]&&!present[x]{return fmt.Errorf("shared rule disappeared during intent recovery")}}
 }
 affected:=map[string]bool{}
 for ip,a:=range old{if _,ok:=next[ip];!ok{
  if !priorOverlay(a.Destination,before.IPv4Overrides[ip]){return fmt.Errorf("native return lacks prior overlay")}
  if e=nativeReturnIdentity(s,a);e!=nil{return e}
  if e=nativeReturnScope(s,a,st.LAN);e!=nil{return e}
  affected[ip]=true
 }}
 for ip,a:=range next{
  want:=a.Destination;if want=="wan"{want="main"}
  if a.Destination==base[ip]{want=""}
  if after.IPv4Overrides[ip]!=want{return fmt.Errorf("new overlay inconsistent with native base")}
  if _,ok:=old[ip];!ok{
   if a.Destination!=base[ip]{return fmt.Errorf("addition not at native base")}
   affected[ip]=true;continue
  }
  if before.IPv4Overrides[ip]!=after.IPv4Overrides[ip]||old[ip].Destination!=a.Destination{
   if !priorOverlay(old[ip].Destination,before.IPv4Overrides[ip])||after.IPv4Overrides[ip]!=""||base[ip]!=a.Destination{return fmt.Errorf("preference recovery lacks exact prior overlay")}
   affected[ip]=true
  }
  if p.Side==control.BeforeSide{
   if (st.Preferred[ip]!=base[ip])!=affected[ip]{return fmt.Errorf("unverified prior preference change")}
  }else if st.Preferred[ip]!=base[ip]{return fmt.Errorf("committed preference changed")}
 }
 if len(affected)==0{return fmt.Errorf("no affected intent policy")}
 oldSlot,newSlot:="A","B"
 if p.Side==control.BeforeSide{oldSlot=st.Kernel.Slot;if oldSlot=="B"{newSlot="A"}}else{newSlot=st.Kernel.Slot;if newSlot=="A"{oldSlot="B"}}
 prev,e:=firewall.Build(before,before,st.LAN,oldSlot);if e!=nil{return e}
 fw,e:=firewall.Build(before,after,st.LAN,newSlot);if e!=nil{return e}
 if !reflect.DeepEqual(prev.Final,r.Firewall.Before)||!reflect.DeepEqual(fw,r.Firewall.After){return fmt.Errorf("journal firewall plan not canonical")}
 current:=after
 if p.Side==control.BeforeSide{current=before}
 if !projectionEqual(current,st.Projection){return fmt.Errorf("committed projection changed")}
 // Mixed guarded policy is not a verified forwarding path. Only the
 // coherent-side plan (Active populated) may release guards or clean up.
 if len(p.Active)>0{
  scope:=routing.KernelProjection{IPv4Overrides:map[string]string{},IPv4ExpectedEgress:map[string]string{}}
  for ip:=range affected{
   if p.Side==control.AfterSide{if _,ok:=next[ip];!ok{
    if e=verifyNativeReturn(ctx,t.g.Runner,s,old[ip],st.LAN,t.g.Target4,t.g.Target6);e!=nil{return e};continue
   }}
   if p.Side==control.BeforeSide{
    if _,ok:=old[ip];!ok{
     if e=routeverify.VerifyNativeIPv4(ctx,t.g.Runner,st.LAN.Interface,ip,t.g.Target4,base[ip]);e!=nil{return e}
     continue
    }
   }
   for _,v:=range current.IPv6Targets{if v.IPv4==ip{scope.IPv6Targets=append(scope.IPv6Targets,v);scope.IPv4ExpectedEgress[ip]=current.IPv4ExpectedEgress[ip];if x,ok:=current.IPv4Overrides[ip];ok{scope.IPv4Overrides[ip]=x}}}
  }
  if len(scope.IPv6Targets)>0{
   ev,e:=routeverify.Verify(ctx,t.g.Runner,scope,st.LAN.Interface,t.g.Target4,t.g.Target6)
   if e!=nil||!ev.Complete{return fmt.Errorf("recovery affected routes incomplete: %v",e)}
  }
 }
 side,e:=t.Identify(ctx,r);if e!=nil{return e}
 if side!=p.Side{return fmt.Errorf("committed recovery side changed")}
 return nil
}

func(g IntentGate)RecoverObserved(ctx context.Context,c control.Controller,digest string)(control.RecoveryResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return control.RecoveryResult{},fmt.Errorf("incomplete intent recovery adapters")}
 return c.RecoverIntentObserved(ctx,g.Runner,intentRecovery{g},digest)
}
