package cycle

import(
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "reflect"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// PrepareForward creates an immutable proposal, not a live transaction.
// Only pure native-base preference changes with stable membership are
// accepted. No overlay is fabricated to make the old route restorable.
func PrepareForward(p config.AdaptiveProfile,boot string,prior runtime.Record,sample health.Sample,current discovery.Snapshot,lan firewall.LAN,now int64)(control.Record,error){
 var out control.Record
 q,e:=PrepareIntent(p,boot,prior,sample,current,lan,now);if e!=nil{return out,e}
 if q.After==nil||q.Action!="reconcile_policy"||q.ProfileChanged{return out,fmt.Errorf("forward plan unavailable: %v",q.Blockers)}
 a,b:=q.Before,*q.After
 if e=validateForwardPair(a,b);e!=nil{return out,e}
 if e=a.Kernel.Ledger.Verify(current.Rules4,current.Rules6);e!=nil{return out,e}
 for _,h:=range current.Inventory.Hosts{if e=exactNativeBase(current.Rules4,h.IPv4,h.Interface);e!=nil{return out,e}}
 fw,e:=firewall.Build(a.Projection,b.Projection,a.LAN,b.Kernel.Slot);if e!=nil{return out,e}
 x,e:=runtime.Digest(a);if e!=nil{return out,e};y,e:=runtime.Digest(b);if e!=nil{return out,e}
 rawA,e:=json.Marshal(a);if e!=nil{return out,e};rawB,e:=json.Marshal(b);if e!=nil{return out,e}
 out=control.Record{Schema:control.Schema,Phase:"forward_prepare",UpdatedUnix:now,Transition:routing.Transition{IntentFingerprint:b.IntentFingerprint,PreviousIntentFingerprint:a.IntentFingerprint,Previous:a.Kernel.Assignments,Desired:b.Kernel.Assignments},Before:a.Kernel.Ledger,After:b.Kernel.Ledger,Identity:&control.RecoveryIdentity{BootID:boot,BeforeDigest:x,AfterDigest:y},Firewall:&control.FirewallRecord{Before:a.Kernel.Chains,After:fw},Forward:&control.ForwardPayload{Before:rawA,After:rawB,GuardProtocol:true}}
 return out,out.Validate()
}
func validateForwardPair(a,b runtime.Record)error{
 if e:=a.Validate();e!=nil{return e};if e:=b.Validate();e!=nil{return e}
 if a.BootID!=b.BootID||a.IntentFingerprint==b.IntentFingerprint||a.Profile!=b.Profile||a.ProfileFingerprint==""||a.ProfileFingerprint!=b.ProfileFingerprint||!reflect.DeepEqual(a.LAN,b.LAN)||a.Kernel.Slot==""||b.Kernel.Slot==""||a.Kernel.Slot==b.Kernel.Slot||b.CommittedUnix<a.CommittedUnix||b.LastSampleUnix<=a.LastSampleUnix{return fmt.Errorf("forward record identity mismatch")}
 old,next:=byIP(a.Kernel.Assignments),byIP(b.Kernel.Assignments)
 if len(old)==0||len(old)!=len(next)||len(old)!=len(a.Preferred)||len(next)!=len(b.Preferred){return fmt.Errorf("forward membership changed")}
 if !reflect.DeepEqual(a.Kernel.Ledger.IPv4,b.Kernel.Ledger.IPv4)||!reflect.DeepEqual(a.Projection.IPv4Overrides,b.Projection.IPv4Overrides){return fmt.Errorf("forward IPv4 overlay changed")}
 changed:=0
 for ip,v:=range old{
  w,ok:=next[ip];if !ok||v.MAC!=w.MAC{return fmt.Errorf("forward identity changed")}
  if a.Preferred[ip]==b.Preferred[ip]{
   if v!=w||!reflect.DeepEqual(a.Decisions[ip],b.Decisions[ip])||a.Projection.IPv4ExpectedEgress[ip]!=b.Projection.IPv4ExpectedEgress[ip]{return fmt.Errorf("retained policy changed")}
   for _,t:=range a.Projection.IPv6Targets{if t.IPv4==ip{found:=false;for _,z:=range b.Projection.IPv6Targets{if z==t{found=true;break}};if !found{return fmt.Errorf("retained IPv6 policy changed")}}}
   continue
  }
  if v.Destination!=a.Preferred[ip]||w.Destination!=b.Preferred[ip]||v.Destination==w.Destination||a.Projection.IPv4Overrides[ip]!=""||b.Projection.IPv4Overrides[ip]!=""{return fmt.Errorf("not a native-only base change")}
  want:=decision.AdaptiveState{};want.LastSwitchUnix=b.CommittedUnix
  if !reflect.DeepEqual(want,b.Decisions[ip]){return fmt.Errorf("unexpected forward decision history")}
  changed++
 }
 if changed==0{return fmt.Errorf("no native-only base change")}
 l,e:=kernelrules.Build(b.Projection,a.Kernel.Ledger);if e!=nil||!reflect.DeepEqual(l,b.Kernel.Ledger){return fmt.Errorf("noncanonical forward ledger")}
 return nil
}
// DecodeForward verifies typed state, canonical serialization, identity,
// ledger and full firewall plan. A successful decode is not live evidence.
func DecodeForward(r control.Record)(runtime.Record,runtime.Record,error){
 var a,b runtime.Record
 if e:=r.Validate();e!=nil{return a,b,e}
 if r.Forward==nil{return a,b,fmt.Errorf("not a forward journal")}
 decode:=func(raw json.RawMessage,v *runtime.Record)error{
  d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
  if e:=d.Decode(v);e!=nil{return e};var extra any;if e:=d.Decode(&extra);e!=io.EOF{return fmt.Errorf("trailing forward record")}
  return v.Validate()
 }
 if e:=decode(r.Forward.Before,&a);e!=nil{return a,b,e};if e:=decode(r.Forward.After,&b);e!=nil{return a,b,e}
 if e:=validateForwardPair(a,b);e!=nil{return a,b,e}
 x,e:=runtime.Digest(a);if e!=nil{return a,b,e};y,e:=runtime.Digest(b);if e!=nil{return a,b,e}
 t:=routing.Transition{IntentFingerprint:b.IntentFingerprint,PreviousIntentFingerprint:a.IntentFingerprint,Previous:a.Kernel.Assignments,Desired:b.Kernel.Assignments}
 fw,e:=firewall.Build(a.Projection,b.Projection,a.LAN,b.Kernel.Slot);if e!=nil{return a,b,e}
 if x!=r.Identity.BeforeDigest||y!=r.Identity.AfterDigest||a.BootID!=r.Identity.BootID||!reflect.DeepEqual(t,r.Transition)||!reflect.DeepEqual(a.Kernel.Ledger,r.Before)||!reflect.DeepEqual(b.Kernel.Ledger,r.After)||!reflect.DeepEqual(a.Kernel.Chains,r.Firewall.Before)||!reflect.DeepEqual(fw,r.Firewall.After){return a,b,fmt.Errorf("forward journal canonical evidence mismatch")}
 return a,b,nil
}
// InspectForward is read-only. Verify new native IPv4 path and exact old
// IPv6 mark simulation separately, not a fictitious coherent old route.
func(g IntentGate)InspectForward(ctx context.Context,p config.AdaptiveProfile,sample health.Sample)(control.Record,error){
 var out control.Record
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""{return out,fmt.Errorf("incomplete forward adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e};if prior==nil{return out,fmt.Errorf("no established prior state")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 out,e=PrepareForward(p,boot,*prior,sample,s,prior.LAN,now);if e!=nil{return out,e}
 a,b,e:=DecodeForward(out);if e!=nil{return out,e}
 if time.Unix(now,0).After(g.Clock()){return out,fmt.Errorf("clock regressed")}
 o:=intentObserver{g:g,p:p,sample:sample,plan:IntentPlan{Before:a,After:&b}}
 if _,e=o.read(ctx,a);e!=nil{return out,e}
 d:=firewall.Driver{Runner:g.Runner}
 for _,c:=range a.Kernel.Chains{v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||!v.First{return out,fmt.Errorf("old chain not intact: %s",c.Name)}}
 for _,c:=range append(append([]firewall.Chain{},out.Firewall.After.Final...),out.Firewall.After.Temporary...){v,e:=d.Inspect(ctx,c);if e!=nil||v.Exists{return out,fmt.Errorf("forward stage not absent: %s",c.Name)}}
 for _,v:=range a.Kernel.Assignments{
  if a.Preferred[v.IP]==b.Preferred[v.IP]{continue}
  if e=routeverify.VerifyNativeIPv4(ctx,g.Runner,a.LAN.Interface,v.IP,g.Target4,b.Preferred[v.IP]);e!=nil{return out,e}
  for _,t:=range a.Projection.IPv6Targets{if t.IPv4==v.IP{
   if e=routeverify.VerifyMarkedIPv6(ctx,g.Runner,a.LAN.Interface,v.MAC,g.Target6,t.Egress,t.Destination,t.Mark);e!=nil{return out,e}
  }}
 }
 return out,ctx.Err()
}
