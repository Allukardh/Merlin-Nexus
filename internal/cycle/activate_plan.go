package cycle

import(
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "reflect"
 "sort"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
// PrepareActivation is read-only. The bootstrap planner is reused solely
// to build a fresh canonical policy, never to replace the actual idle
// prior record or infer permission to execute an ordinary transaction.
func PrepareActivation(p config.AdaptiveProfile,boot string,prior runtime.Record,sample health.Sample,current discovery.Snapshot,lan firewall.LAN,now int64)(control.Record,error){
 var out control.Record
 if e:=prior.Validate();e!=nil{return out,e}
 if prior.BootID!=boot{return out,runtime.ErrDifferentBoot}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if !prior.Idle||prior.ProfileFingerprint!=fp||prior.Profile!=p.Name||!reflect.DeepEqual(prior.LAN,lan)||prior.CommittedUnix>=sample.Snapshot.ObservedAt||prior.CommittedUnix>now||!freshIntent(current,now)||current.IntentFingerprint==prior.IntentFingerprint||current.Inventory.IntentStatus!=inventory.IntentSelected||len(current.Inventory.Hosts)==0{return out,fmt.Errorf("activation scope or fresh selection unavailable")}
 if e=prior.Kernel.Ledger.Verify(current.Rules4,current.Rules6);e!=nil{return out,e}
 q,e:=Prepare(p,boot,nil,sample,current,lan,now);if e!=nil{return out,e}
 if q.Action!="bootstrap"||q.After==nil{return out,fmt.Errorf("activation base paths not verified")}
 if e=activationInventory(current,*q.After);e!=nil{return out,e}
 return activationRecord(prior,*q.After)
}
func activationInventory(s discovery.Snapshot,b runtime.Record)error{
 return initialInventory(s,b.IntentFingerprint,b.Kernel.Assignments,b.LAN)
}
// initialInventory is shared by initial policy planners, not an admission
// receipt. Every selected identity must use its native Director base.
func initialInventory(s discovery.Snapshot,intent string,assignments []routing.Assignment,lan firewall.LAN)error{
 if s.Inventory.IntentStatus!=inventory.IntentSelected||!s.ObservationComplete||s.IntentFingerprint!=intent||!s.NeighborsRead||len(s.Inventory.Hosts)!=len(assignments){return fmt.Errorf("activation inventory changed")}
 visible:=map[string]bool{};for _,n:=range s.Neighbors{m,e:=normalizedMAC(n.MAC);if e==nil{visible[m]=true}}
 by:=byIP(assignments);seen:=map[string]bool{}
 for _,h:=range s.Inventory.Hosts{
  m,e:=normalizedMAC(h.MAC);a,ok:=by[h.IPv4]
  if e!=nil||!ok||seen[m]||a.MAC!=m||a.Destination!=h.Interface||!visible[m]{return fmt.Errorf("activation identity or neighbor not verified")}
  seen[m]=true
  if e=exactNativeBase(s.Rules4,h.IPv4,h.Interface);e!=nil{return e}
  if e=nativeReturnScope(s,a,lan);e!=nil{return e}
 }
 return nil
}
func activationRecord(a,b runtime.Record)(control.Record,error){return initialRecord(&a,b)}
func initialRecord(prior *runtime.Record,b runtime.Record)(control.Record,error){
 var a runtime.Record
 if prior!=nil{a=*prior}
 var out control.Record
 if prior!=nil{if e:=a.Validate();e!=nil{return out,e}}
 if e:=b.Validate();e!=nil{return out,e}
 if prior!=nil&&(!a.Idle||a.BootID!=b.BootID||a.IntentFingerprint==b.IntentFingerprint||a.Profile!=b.Profile||a.ProfileFingerprint!=b.ProfileFingerprint||!reflect.DeepEqual(a.LAN,b.LAN)||b.LastSampleUnix<=a.CommittedUnix){return out,fmt.Errorf("invalid idle prior")}
 if b.Idle||b.Kernel.Slot!="A"||len(b.Kernel.Assignments)==0||b.ProfileFingerprint==""||b.LastSampleUnix<=0||b.CommittedUnix<b.LastSampleUnix||len(b.Kernel.Ledger.IPv4)!=0||len(b.Projection.IPv4Overrides)!=0{return out,fmt.Errorf("invalid activation state pair")}
 ips:=[]string{};macs:=map[string]bool{}
 for _,v:=range b.Kernel.Assignments{
  if v.Destination!=b.Preferred[v.IP]||!reflect.DeepEqual(b.Decisions[v.IP],decision.AdaptiveState{})||macs[v.MAC]{return out,fmt.Errorf("activation must use base and reset history")}
  ips=append(ips,v.IP);macs[v.MAC]=true
 }
 if !sort.StringsAreSorted(ips){return out,fmt.Errorf("noncanonical activation order")}
 l,e:=kernelrules.Build(b.Projection,a.Kernel.Ledger);if e!=nil||!reflect.DeepEqual(l,b.Kernel.Ledger){return out,fmt.Errorf("noncanonical activation ledger")}
 fw,e:=firewall.Build(a.Projection,b.Projection,b.LAN,"A");if e!=nil{return out,e}
 var x string
 rawA:=json.RawMessage("null")
 if prior!=nil{x,e=runtime.Digest(a);if e!=nil{return out,e};rawA,e=json.Marshal(a);if e!=nil{return out,e}}
 y,e:=runtime.Digest(b);if e!=nil{return out,e};rawB,e:=json.Marshal(b);if e!=nil{return out,e}
 out=control.Record{Schema:control.Schema,Phase:"activate_prepare",UpdatedUnix:b.CommittedUnix,Transition:routing.Transition{IntentFingerprint:b.IntentFingerprint,PreviousIntentFingerprint:a.IntentFingerprint,Desired:b.Kernel.Assignments},Before:a.Kernel.Ledger,After:b.Kernel.Ledger,Identity:&control.RecoveryIdentity{BootID:b.BootID,BeforeAbsent:prior==nil,BeforeDigest:x,AfterDigest:y},Firewall:&control.FirewallRecord{After:fw},Activation:&control.ForwardPayload{Before:rawA,After:rawB,GuardProtocol:true}}
 return out,out.Validate()
}
func DecodeActivation(r control.Record)(runtime.Record,runtime.Record,error){return decodeInitial(r,false)}
func DecodeBootstrap(r control.Record)(runtime.Record,error){_,b,e:=decodeInitial(r,true);return b,e}
func decodeInitial(r control.Record,absent bool)(runtime.Record,runtime.Record,error){
 var a,b runtime.Record
 if e:=r.Validate();e!=nil{return a,b,e}
 if r.InitialAbort!=nil{return a,b,fmt.Errorf("initial abort requires dedicated decoder")}
 if r.Activation==nil||r.Identity.BeforeAbsent!=absent{return a,b,fmt.Errorf("initial transaction prior kind mismatch")}
 decode:=func(raw json.RawMessage,v *runtime.Record)error{
  d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
  if e:=d.Decode(v);e!=nil{return e};var extra any;if e:=d.Decode(&extra);e!=io.EOF{return fmt.Errorf("trailing activation record")}
  return v.Validate()
 }
 var prior *runtime.Record
 if !absent{if e:=decode(r.Activation.Before,&a);e!=nil{return a,b,e};prior=&a}
 if e:=decode(r.Activation.After,&b);e!=nil{return a,b,e}
 want,e:=initialRecord(prior,b);if e!=nil{return a,b,e}
 if !reflect.DeepEqual(want.Identity,r.Identity)||!reflect.DeepEqual(want.Transition,r.Transition)||!reflect.DeepEqual(want.Before,r.Before)||!reflect.DeepEqual(want.After,r.After)||!reflect.DeepEqual(want.Firewall,r.Firewall){return a,b,fmt.Errorf("activation canonical evidence mismatch")}
 return a,b,nil
}
// InspectActivation does not write state, journal or kernel.
func(g IntentGate)InspectActivation(ctx context.Context,p config.AdaptiveProfile,sample health.Sample)(control.Record,error){
 var out control.Record
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return out,fmt.Errorf("incomplete activation adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 old,e:=g.Store.Load(boot);if e!=nil{return out,e};if old==nil{return out,fmt.Errorf("idle state absent")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 audit:=preflight.Audit(ctx,g.Runner,s,kernelrules.Ledger{},nil)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,old.LAN){return out,fmt.Errorf("activation native audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return out,fmt.Errorf("legacy hooks: %v",v)}
 out,e=PrepareActivation(p,boot,*old,sample,s,audit.LAN,now);if e!=nil{return out,e}
 _,b,e:=DecodeActivation(out);if e!=nil{return out,e}
 for _,v:=range b.Kernel.Assignments{if e=routeverify.VerifyNativeIPv4(ctx,g.Runner,b.LAN.Interface,v.IP,g.Target4,v.Destination);e!=nil{return out,e}}
 return out,ctx.Err()
}
