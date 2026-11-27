package cycle

import(
 "context"
 "fmt"
 "reflect"
 "strconv"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// IntentGate is deliberately separate from ordinary adaptive Observer.
// Scope: additions and preference changes with an exact prior overlay.
// No operation relies on a removed native base for rollback.
type IntentGate struct{
 MetadataGate
 Target4,Target6 string
}
type intentObserver struct{
 g IntentGate
 p config.AdaptiveProfile
 sample health.Sample
 plan IntentPlan
}
func(t *intentObserver)transition()routing.Transition{
 return routing.Transition{IntentFingerprint:t.plan.After.IntentFingerprint,PreviousIntentFingerprint:t.plan.Before.IntentFingerprint,Previous:t.plan.Before.Kernel.Assignments,Desired:t.plan.After.Kernel.Assignments}
}
func(t *intentObserver)ValidateIntentTransition(v routing.Transition)error{
 if t.plan.After==nil||t.plan.Action!="reconcile_policy"||!reflect.DeepEqual(v,t.transition())||v.PreviousIntentFingerprint==v.IntentFingerprint||v.PreviousIntentFingerprint==""||t.plan.Before.Kernel.Slot==""{return fmt.Errorf("invalid explicit intent transaction")}
 if t.plan.ProfileChanged{return fmt.Errorf("reconcile profile separately")}
 if len(t.plan.After.Kernel.Assignments)==0{return fmt.Errorf("last managed host requires separate lifecycle contract")}
 if len(t.plan.Changes)==0{return fmt.Errorf("missing intent changes")}
 next:=byIP(t.plan.After.Kernel.Assignments)
 for _,a:=range t.plan.Before.Kernel.Assignments{if v,ok:=next[a.IP];!ok||v.MAC!=a.MAC{return fmt.Errorf("removal or identity migration requires dedicated lifecycle contract")}}
 for _,c:=range t.plan.Changes{
  if c.Kind=="added"{continue}
  if c.Kind=="preference_changed"&&c.NewBase==c.NewDestination&&c.OldBase!=c.NewBase&&priorOverlay(c.OldDestination,t.plan.Before.Projection.IPv4Overrides[c.IP]){continue}
  return fmt.Errorf("intent change requires separate native rollback contract: %s",c.Kind)
 }
 return nil
}
// exactNativeBase requires one simple source-specific rule outside Nexus's
// reserved priorities. Unknown or duplicate matching source rules block.
// Effective lookup is independently verified; this is not a general
// parser for arbitrary native policy precedence.
func exactNativeBase(raw,ip,base string)error{
 matches:=0
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)==0{continue}
  n,e:=strconv.Atoi(strings.TrimSuffix(f[0],":"));if e!=nil{return fmt.Errorf("malformed native rule")}
  if n>=9000&&n<=9999{continue}
  found:=false
  for i:=1;i+1<len(f);i++{if f[i]=="from"&&strings.TrimSuffix(f[i+1],"/32")==ip{found=true}}
  if !found{continue}
  if n<10000||n>=32766||len(f)!=5||f[1]!="from"||f[3]!="lookup"||f[4]!=base{return fmt.Errorf("unexpected native source rule for %s",ip)}
  matches++
 }
 if matches!=1{return fmt.Errorf("native base not uniquely established for %s",ip)}
 return nil
}
func(t *intentObserver)read(ctx context.Context,st runtime.Record)(discovery.Snapshot,error){
 g:=t.g
 boot,e:=runtime.BootID(g.Files);if e!=nil{return discovery.Snapshot{},e}
 if boot!=st.BootID{return discovery.Snapshot{},runtime.ErrDifferentBoot}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=t.plan.After.IntentFingerprint{return s,fmt.Errorf("current native intent changed")}
 fw,e:=firewall.Build(t.plan.Before.Projection,t.plan.After.Projection,st.LAN,t.plan.After.Kernel.Slot);if e!=nil{return s,e}
 allowed:=append(append(append([]firewall.Chain{},t.plan.Before.Kernel.Chains...),fw.Final...),fw.Temporary...)
 audit:=preflight.Audit(ctx,g.Runner,s,st.Kernel.Ledger,allowed)
 if !audit.Ready||!reflect.DeepEqual(st.LAN,audit.LAN){return s,fmt.Errorf("native intent audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return s,fmt.Errorf("legacy hooks: %v",v)}
 // Even retained hosts must keep their native source rule. A native
 // rebuild may have changed more than the edit that initiated this plan.
 if len(s.Inventory.Hosts)!=len(t.plan.After.Kernel.Assignments){return s,fmt.Errorf("current host coverage changed")}
 for _,h:=range s.Inventory.Hosts{
  if t.plan.After.Preferred[h.IPv4]!=h.Interface{return s,fmt.Errorf("current native preference changed")}
  if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return s,e}
 }
 // Refuse a changed MAC/IP binding even with an otherwise valid plan.
 byHost:=byIP(t.plan.After.Kernel.Assignments)
 for _,h:=range s.Inventory.Hosts{
  m,e:=normalizedMAC(h.MAC);if e!=nil{return s,e}
  a,ok:=byHost[h.IPv4];if !ok||a.MAC!=m{return s,fmt.Errorf("current host identity changed")}
 }
 for _,c:=range t.plan.Changes{if c.Kind=="removed_to_native"{
  a:=byIP(t.plan.Before.Kernel.Assignments)[c.IP]
  if e=nativeReturnIdentity(s,a);e!=nil{return s,e}
  if e=nativeReturnScope(s,a,st.LAN);e!=nil{return s,e}
 }}
 return s,nil
}
func(t *intentObserver)RecoveryIdentity(ctx context.Context)(*control.RecoveryIdentity,error){
 if e:=ctx.Err();e!=nil{return nil,e}
 if e:=t.ValidateIntentTransition(t.transition());e!=nil{return nil,e}
 return t.recoveryIdentity(ctx)
}

// Shared evidence reader, not a writer entry. Historical simulator
// fixtures may reuse it without enabling legacy removal in production.
func(t *intentObserver)recoveryIdentity(ctx context.Context)(*control.RecoveryIdentity,error){
 if e:=ctx.Err();e!=nil{return nil,e}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return nil,e}
 if boot!=t.plan.Before.BootID{return nil,runtime.ErrDifferentBoot}
 saved,e:=t.g.Store.Load(boot);if e!=nil{return nil,e}
 if saved==nil||!reflect.DeepEqual(*saved,t.plan.Before){return nil,fmt.Errorf("prior intent changed")}
 a,e:=runtime.Digest(*saved);if e!=nil{return nil,e}
 b,e:=runtime.Digest(*t.plan.After);if e!=nil{return nil,e}
 id:=&control.RecoveryIdentity{BootID:boot,BeforeDigest:a,AfterDigest:b}
 return id,id.Validate()
}
func(t *intentObserver)Preflight(ctx context.Context,v routing.Transition)error{
 if e:=t.ValidateIntentTransition(v);e!=nil{return e}
 return t.preflight(ctx)
}
func(t *intentObserver)preflight(ctx context.Context)error{
 if _,e:=t.recoveryIdentity(ctx);e!=nil{return e}
 s,e:=t.read(ctx,t.plan.Before);if e!=nil{return e}
 fresh,e:=PrepareIntent(t.p,t.plan.Before.BootID,t.plan.Before,t.sample,s,t.plan.Before.LAN,t.g.Clock().Unix());if e!=nil{return e}
 if fresh.After==nil||fresh.Action!=t.plan.Action||!reflect.DeepEqual(fresh.Changes,t.plan.Changes){return fmt.Errorf("intent plan changed")}
 expected:=*t.plan.After
 expected.CommittedUnix=fresh.After.CommittedUnix
 // Replanning at a later second may move the proposed timestamp for
 // actual switches; the transaction retains the originally prepared time.
 expected.Decisions=map[string]decision.AdaptiveState{}
 for ip,v:=range t.plan.After.Decisions{expected.Decisions[ip]=v}
 for _,c:=range t.plan.Changes{if c.Kind=="preference_changed"&&c.OldDestination!=c.NewDestination{v:=expected.Decisions[c.IP];v.LastSwitchUnix=fresh.After.CommittedUnix;expected.Decisions[c.IP]=v}}
 if !reflect.DeepEqual(expected,*fresh.After){return fmt.Errorf("intent proposal changed")}
 return t.verifySide(ctx,t.plan.Before)
}
func(t *intentObserver)verifySide(ctx context.Context,st runtime.Record)error{
 s,e:=t.read(ctx,st);if e!=nil{return e}
 before:=reflect.DeepEqual(st.Kernel,t.plan.Before.Kernel)
 scope:=routing.KernelProjection{IPv4ExpectedEgress:map[string]string{},IPv4Overrides:map[string]string{}}
 for _,c:=range t.plan.Changes{
  if !before&&c.Kind=="removed_to_native"{
   if e:=verifyNativeReturn(ctx,t.g.Runner,s,byIP(t.plan.Before.Kernel.Assignments)[c.IP],st.LAN,t.g.Target4,t.g.Target6);e!=nil{return e}
   continue
  }
  if before&&c.Kind=="added"{
   if e:=routeverify.VerifyNativeIPv4(ctx,t.g.Runner,st.LAN.Interface,c.IP,t.g.Target4,c.NewBase);e!=nil{return e}
   continue
  }
  found:=false
  for _,v:=range st.Projection.IPv6Targets{if v.IPv4==c.IP{
   found=true;scope.IPv6Targets=append(scope.IPv6Targets,v)
   scope.IPv4ExpectedEgress[c.IP]=st.Projection.IPv4ExpectedEgress[c.IP]
   if x,ok:=st.Projection.IPv4Overrides[c.IP];ok{scope.IPv4Overrides[c.IP]=x}
  }}
  if !found{return fmt.Errorf("missing affected projection")}
 }
 if len(scope.IPv6Targets)==0{return nil}
 ev,e:=routeverify.Verify(ctx,t.g.Runner,scope,st.LAN.Interface,t.g.Target4,t.g.Target6)
 if e!=nil||!ev.Complete{return fmt.Errorf("intent route verification incomplete: %v",e)}
 return nil
}
func(t *intentObserver)record(s kernelbackend.State)(runtime.Record,error){
 if reflect.DeepEqual(s,t.plan.Before.Kernel){return t.plan.Before,nil}
 if reflect.DeepEqual(s,t.plan.After.Kernel){return *t.plan.After,nil}
 return runtime.Record{},fmt.Errorf("unknown intent kernel state")
}
func(t *intentObserver)Verify(ctx context.Context,s kernelbackend.State)error{
 st,e:=t.record(s);if e!=nil{return e}
 return t.verifySide(ctx,st)
}
func(t *intentObserver)Persist(ctx context.Context,s kernelbackend.State)error{
 st,e:=t.record(s);if e!=nil{return e}
 if e=t.verifySide(ctx,st);e!=nil{return e}
 saved,e:=t.g.Store.Load(st.BootID);if e!=nil{return e}
 if saved==nil||(!reflect.DeepEqual(*saved,t.plan.Before)&&!reflect.DeepEqual(*saved,*t.plan.After)){return fmt.Errorf("committed state changed during intent transaction")}
 return t.g.Store.Save(st,st.BootID)
}
// Execute prepares without writing; the shared backend acquires the lock,
// binds the exact prior digest and recomputes the plan before staging.
func(g IntentGate)Execute(ctx context.Context,c control.Controller,p config.AdaptiveProfile,sample health.Sample)(routing.TransactionResult,error){
 var out routing.TransactionResult
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return out,fmt.Errorf("incomplete intent adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e}
 if prior==nil{return out,fmt.Errorf("no established prior intent")}
 s:=discovery.Read(ctx,g.Runner,g.Files,g.Clock().Unix())
 removed,_,e:=intentRemovalScope(*prior,s);if e!=nil{return out,e}
 if removed{return out,fmt.Errorf("removal requires a dedicated lifecycle contract")}
 plan,e:=PrepareIntent(p,boot,*prior,sample,s,prior.LAN,g.Clock().Unix());if e!=nil{return out,e}
 o:=&intentObserver{g:g,p:p,sample:sample,plan:plan}
 if plan.After==nil{return out,fmt.Errorf("intent plan blocked: %v",plan.Blockers)}
 v:=o.transition()
 if e=o.ValidateIntentTransition(v);e!=nil{return out,e}
 return kernelbackend.Run(ctx,c,g.Runner,firewall.Driver{Runner:g.Runner},o,kernelbackend.Request{Transition:v,Prior:prior.Kernel,OldProjection:prior.Projection,NewProjection:plan.After.Projection,LAN:prior.LAN})
}
