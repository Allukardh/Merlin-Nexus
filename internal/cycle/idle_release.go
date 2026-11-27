package cycle

import(
 "bytes"
 "context"
 "encoding/json"
 "fmt"
 "io"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func retirementRecord(a,b runtime.Record)(control.Record,error){
 return canonicalRetirementRecord(a,b,"")
}

// ExpandedRetirementRecord derives the mode from the canonical prior.
// This is evidence construction only; existing executors refuse it.
func ExpandedRetirementRecord(a,b runtime.Record)(control.Record,error){
 scope,e:=ClassifyRetirementPrior(a);if e!=nil{return control.Record{},e}
 return canonicalRetirementRecord(a,b,scope.Mode)
}

func canonicalRetirementRecord(a,b runtime.Record,mode control.RetirementMode)(control.Record,error){
 var r control.Record
 scope,e:=ClassifyRetirementPrior(a);if e!=nil{return r,e}
 if e=b.Validate();e!=nil{return r,e}
 if !b.Idle||a.BootID!=b.BootID||a.IntentFingerprint==b.IntentFingerprint||a.ProfileFingerprint!=b.ProfileFingerprint||a.Profile!=b.Profile||!reflect.DeepEqual(a.LAN,b.LAN)||b.CommittedUnix<a.CommittedUnix{return r,fmt.Errorf("invalid retirement record pair")}
 if mode==""{
  if len(scope.Hosts)!=1||scope.Mode!=RetirementRestorable{return r,fmt.Errorf("legacy retirement requires one restorable overlay")}
 }else if mode!=scope.Mode{return r,fmt.Errorf("retirement mode does not match canonical prior")}
 // Require the unique canonical empty idle record. No hidden counters
 // or projection/assignment data can be retained after retirement.
 want:=runtime.Record{Schema:runtime.Schema,BootID:a.BootID,IntentFingerprint:b.IntentFingerprint,CommittedUnix:b.CommittedUnix,Profile:a.Profile,ProfileFingerprint:a.ProfileFingerprint,LAN:a.LAN,Idle:true}
 if !reflect.DeepEqual(want,b){return r,fmt.Errorf("noncanonical idle record")}
 fw,e:=firewall.Build(a.Projection,b.Projection,a.LAN,a.Kernel.Slot);if e!=nil{return r,e}
 fw.Final=nil
 x,e:=runtime.Digest(a);if e!=nil{return r,e};y,e:=runtime.Digest(b);if e!=nil{return r,e}
 rawA,e:=json.Marshal(a);if e!=nil{return r,e};rawB,e:=json.Marshal(b);if e!=nil{return r,e}
 r=control.Record{Schema:control.Schema,Phase:"retire_prepare",UpdatedUnix:b.CommittedUnix,Transition:routing.Transition{IntentFingerprint:b.IntentFingerprint,PreviousIntentFingerprint:a.IntentFingerprint,Previous:a.Kernel.Assignments},Before:a.Kernel.Ledger,After:b.Kernel.Ledger,Identity:&control.RecoveryIdentity{BootID:a.BootID,BeforeDigest:x,AfterDigest:y},Firewall:&control.FirewallRecord{Before:a.Kernel.Chains,After:fw},Retirement:&control.ForwardPayload{Before:rawA,After:rawB,GuardProtocol:true},RetirementMode:mode}
 return r,r.Validate()
}
func DecodeRetirement(r control.Record)(runtime.Record,runtime.Record,error){
 if r.RetirementMode!=""{return runtime.Record{},runtime.Record{},fmt.Errorf("expanded retirement execution not enabled")}
 return decodeRetirementPair(r)
}

func DecodeExpandedRetirement(r control.Record)(runtime.Record,runtime.Record,error){
 if r.RetirementMode==""{return runtime.Record{},runtime.Record{},fmt.Errorf("explicit retirement mode required")}
 return decodeRetirementPair(r)
}

func decodeRetirementPair(r control.Record)(runtime.Record,runtime.Record,error){
 var a,b runtime.Record
 if e:=r.Validate();e!=nil{return a,b,e}
 if r.Retirement==nil{return a,b,fmt.Errorf("not retirement evidence")}
 decode:=func(raw json.RawMessage,v *runtime.Record)error{
  d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
  if e:=d.Decode(v);e!=nil{return e};var extra any;if e:=d.Decode(&extra);e!=io.EOF{return fmt.Errorf("trailing retirement state")}
  return v.Validate()
 }
 if e:=decode(r.Retirement.Before,&a);e!=nil{return a,b,e};if e:=decode(r.Retirement.After,&b);e!=nil{return a,b,e}
 want,e:=canonicalRetirementRecord(a,b,r.RetirementMode);if e!=nil{return a,b,e}
 if !reflect.DeepEqual(want.Identity,r.Identity)||!reflect.DeepEqual(want.Transition,r.Transition)||!reflect.DeepEqual(want.Before,r.Before)||!reflect.DeepEqual(want.After,r.After)||!reflect.DeepEqual(want.Firewall,r.Firewall){return a,b,fmt.Errorf("retirement canonical evidence mismatch")}
 return a,b,nil
}
type retirementGate struct{g IntentGate;p config.AdaptiveProfile}
func(g IntentGate)Retire(ctx context.Context,c control.Controller,p config.AdaptiveProfile,resume bool)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.ForwardResult{},fmt.Errorf("incomplete retirement adapters")}
 return c.Retire(ctx,g.Runner,retirementGate{g,p},resume)
}
func(t retirementGate)Prepare(ctx context.Context)(control.Record,error){
 var r control.Record
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return r,e}
 old,e:=t.g.Store.Load(boot);if e!=nil{return r,e};if old==nil{return r,fmt.Errorf("no committed policy")}
 now:=t.g.Clock().Unix();s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 q,e:=PrepareIdleRelease(t.p,boot,*old,s,old.LAN,now);if e!=nil{return r,e}
 ev,e:=routeverify.Verify(ctx,t.g.Runner,old.Projection,old.LAN.Interface,t.g.Target4,t.g.Target6)
 if e!=nil||!ev.Complete{return r,fmt.Errorf("prior effective policy not verified: %v",e)}
 return retirementRecord(q.Before,q.After)
}
func(t retirementGate)state(ctx context.Context,r control.Record)(runtime.Record,runtime.Record,error){
 a,b,e:=DecodeRetirement(r);if e!=nil{return a,b,e}
 boot,e:=runtime.BootID(t.g.Files);if e!=nil{return a,b,e};if boot!=a.BootID{return a,b,runtime.ErrDifferentBoot}
 st,e:=t.g.Store.Load(boot);if e!=nil{return a,b,e};if st==nil{return a,b,fmt.Errorf("committed state missing")}
 x,e:=runtime.Digest(*st);if e!=nil{return a,b,e}
 switch r.Phase{
 case "retire_release","retire_cleanup":if x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("idle state not committed")}
 case "retire_persist":if x!=r.Identity.BeforeDigest&&x!=r.Identity.AfterDigest{return a,b,fmt.Errorf("unexpected committed state")}
 default:if x!=r.Identity.BeforeDigest{return a,b,fmt.Errorf("prior retirement state changed")}
 }
 fp,e:=t.p.Fingerprint();if e!=nil{return a,b,e}
 if fp!=b.ProfileFingerprint||t.g.Clock().Unix()<b.CommittedUnix{return a,b,fmt.Errorf("retirement profile or clock changed")}
 return a,b,ctx.Err()
}
func(t retirementGate)native(ctx context.Context,a,b runtime.Record)(discovery.Snapshot,error){
 now:=t.g.Clock().Unix();s:=discovery.Read(ctx,t.g.Runner,t.g.Files,now)
 if !freshIntent(s,now)||s.IntentFingerprint!=b.IntentFingerprint||s.Inventory.IntentStatus!=inventory.IntentZero||len(s.Inventory.VPNRules)==0||len(s.Inventory.Hosts)!=0{return s,fmt.Errorf("explicit zero intent changed")}
 h:=a.Kernel.Assignments[0]
 if e:=nativeReturnIdentity(s,h);e!=nil{return s,e}
 return s,nativeReturnScope(s,h,b.LAN)
}
func(t retirementGate)Audit(ctx context.Context,r control.Record,live control.DetachedPlan)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 s,e:=t.native(ctx,a,b);if e!=nil{return e}
 audit:=preflight.Audit(ctx,t.g.Runner,s,live.Ledger,live.Observed)
 if !audit.Ready||!reflect.DeepEqual(audit.LAN,b.LAN){return fmt.Errorf("retirement native audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(t.g.Files,t.g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 return nil
}
func(t retirementGate)Verify(ctx context.Context,r control.Record)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 s,e:=t.native(ctx,a,b);if e!=nil{return e}
 return verifyNativeReturn(ctx,t.g.Runner,s,a.Kernel.Assignments[0],b.LAN,t.g.Target4,t.g.Target6)
}
func(t retirementGate)Persist(ctx context.Context,r control.Record)error{
 _,b,e:=t.state(ctx,r);if e!=nil{return e}
 if e=t.Verify(ctx,r);e!=nil{return e}
 return t.g.Store.Save(b,b.BootID)
}

func(g IntentGate)RollbackRetirement(ctx context.Context,c control.Controller,p config.AdaptiveProfile)(control.RetirementRollbackResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.RetirementRollbackResult{},fmt.Errorf("incomplete retirement rollback adapters")}
 return c.RollbackRetirement(ctx,g.Runner,retirementGate{g,p})
}
func(t retirementGate)VerifyPrior(ctx context.Context,r control.Record)error{
 a,b,e:=t.state(ctx,r);if e!=nil{return e}
 // The original committed digest must still be present. No restoration
 // after idle persistence, and no rewriting native intent.
 st,e:=t.g.Store.Load(a.BootID);if e!=nil{return e};if st==nil{return fmt.Errorf("prior record absent")}
 x,e:=runtime.Digest(*st);if e!=nil{return e};if x!=r.Identity.BeforeDigest{return fmt.Errorf("prior record no longer committed")}
 if _,e=t.native(ctx,a,b);e!=nil{return e}
 ev,e:=routeverify.Verify(ctx,t.g.Runner,a.Projection,a.LAN.Interface,t.g.Target4,t.g.Target6)
 if e!=nil||!ev.Complete{return fmt.Errorf("restored prior route not verified: %v",e)}
 return nil
}

func(g IntentGate)ResumeRetirementObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.ForwardResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.ForwardResult{},fmt.Errorf("incomplete retirement adapters")}
 return c.ResumeRetirementObserved(ctx,g.Runner,retirementGate{g,p},digest)
}
func(g IntentGate)RollbackRetirementObserved(ctx context.Context,c control.Controller,p config.AdaptiveProfile,digest string)(control.RetirementRollbackResult,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||g.Target4==""||g.Target6==""||g.Store.Path==""{return control.RetirementRollbackResult{},fmt.Errorf("incomplete retirement rollback adapters")}
 return c.RollbackRetirementObserved(ctx,g.Runner,retirementGate{g,p},digest)
}
