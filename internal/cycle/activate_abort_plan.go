package cycle

import(
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// InitialAbortPlan describes an uncommitted activation to abandon.
// Neither the original selected target nor a hypothetical idle record
// is persisted. Preserve the exact absent/idle prior until a subsequent
// ordinary clean-idle reconciliation.
type InitialAbortPlan struct{
 OriginalFingerprint string `json:"original_fingerprint"`
 OriginalPhase string `json:"original_phase"`
 BootID string `json:"boot_id"`
 PriorAbsent bool `json:"prior_absent"`
 PriorDigest string `json:"prior_digest,omitempty"`
 SelectedFingerprint string `json:"selected_fingerprint"`
 ZeroFingerprint string `json:"zero_fingerprint"`
 ProfileFingerprint string `json:"profile_fingerprint"`
 LAN firewall.LAN `json:"lan"`
 Hosts []routing.Assignment `json:"hosts"`
 LiveLedger kernelrules.Ledger `json:"live_ledger"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// PrepareInitialAbort validates the immutable initial record, exact
// uncommitted side and fresh changed explicit zero selection. It only
// classifies reserved rules as a known subset, not live chain ownership.
// Independent guarded structural and route evidence are mandatory.
func PrepareInitialAbort(p config.AdaptiveProfile,boot string,prior *runtime.Record,r control.Record,s discovery.Snapshot,lan firewall.LAN,now int64)(InitialAbortPlan,error){
 var out InitialAbortPlan
 if !control.GuardedInitialAbortPhase(r.Phase)||r.Activation==nil||r.Identity==nil{return out,fmt.Errorf("initial abort requires fully guarded pre-persistence phase")}
 a,b,e:=decodeInitial(r,r.Identity.BeforeAbsent);if e!=nil{return out,e}
 if boot==""||boot!=b.BootID{return out,runtime.ErrDifferentBoot}
 if r.Identity.BeforeAbsent{
  if prior!=nil{return out,fmt.Errorf("bootstrap prior must remain absent")}
 }else{
  if prior==nil||!reflect.DeepEqual(*prior,a){return out,fmt.Errorf("idle prior changed before abort")}
 }
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if fp!=b.ProfileFingerprint||p.Name!=b.Profile||!reflect.DeepEqual(lan,b.LAN){return out,fmt.Errorf("initial abort profile or LAN changed")}
 if s.IntentFingerprint==""||s.IntentFingerprint==b.IntentFingerprint{return out,fmt.Errorf("changed explicit zero intent required")}
 live:=kernelrules.Ledger{}
 live.IPv4,e=kernelrules.ParseReserved(kernelrules.V4,s.Rules4);if e!=nil{return out,e}
 live.IPv6,e=kernelrules.ParseReserved(kernelrules.V6,s.Rules6);if e!=nil{return out,e}
 if len(live.IPv4)!=0{return out,fmt.Errorf("initial abort cannot own IPv4 overlays")}
 known:=map[kernelrules.Rule]bool{}
 for _,v:=range r.After.IPv6{known[v]=true}
 for _,v:=range live.IPv6{if !known[v]{return out,fmt.Errorf("foreign initial IPv6 rule")}}
 if r.Phase!="activate_rules"&&!reflect.DeepEqual(live,r.After){return out,fmt.Errorf("initial activation ledger incomplete")}
 if e=nativeZeroScope(s,b.Kernel.Assignments,b.LAN,s.IntentFingerprint,b.CommittedUnix,now,live);e!=nil{return out,e}
 x,e:=control.RecordFingerprint(r);if e!=nil{return out,e}
 return InitialAbortPlan{OriginalFingerprint:x,OriginalPhase:r.Phase,BootID:boot,PriorAbsent:r.Identity.BeforeAbsent,PriorDigest:r.Identity.BeforeDigest,SelectedFingerprint:b.IntentFingerprint,ZeroFingerprint:s.IntentFingerprint,ProfileFingerprint:fp,LAN:b.LAN,Hosts:append([]routing.Assignment(nil),b.Kernel.Assignments...),LiveLedger:live},nil
}

type InitialAbortPayload struct{
 Original control.Record
 Prior *runtime.Record
 Abandoned runtime.Record
 ZeroFingerprint string
 InitialLedger kernelrules.Ledger
}

// DecodeInitialAbort validates the complete original canonical payload.
// The selected target is abandoned, not a previous active policy. No
// new idle record is encoded or inferred by this evidence.
func DecodeInitialAbort(r control.Record)(InitialAbortPayload,error){
 var out InitialAbortPayload
 if e:=r.Validate();e!=nil{return out,e}
 original,e:=control.OriginalInitialActivation(r);if e!=nil{return out,e}
 a,b,e:=decodeInitial(original,original.Identity.BeforeAbsent);if e!=nil{return out,e}
 var prior *runtime.Record
 if !original.Identity.BeforeAbsent{prior=&a}
 return InitialAbortPayload{Original:original,Prior:prior,Abandoned:b,ZeroFingerprint:r.InitialAbort.ZeroFingerprint,InitialLedger:r.InitialAbort.InitialLedger},nil
}
func initialAbortRecord(r control.Record,q InitialAbortPlan,stage control.InitialAbortStageInspection)(control.Record,error){
 var out control.Record
 x,e:=control.RecordFingerprint(r);if e!=nil{return out,e}
 if x!=q.OriginalFingerprint||r.Phase!=q.OriginalPhase{return out,fmt.Errorf("initial abort proposal source mismatch")}
 out=r
 out.Phase="activate_abort_detach"
 out.InitialAbort=&control.InitialAbortEvidence{OriginalPhase:r.Phase,OriginalUpdatedUnix:r.UpdatedUnix,OriginalFingerprint:x,ZeroFingerprint:q.ZeroFingerprint,InitialLedger:q.LiveLedger}
 for _,v:=range r.Firewall.After.Final{if stage.Chains[v.Name].Attached{out.InitialAbort.InitialAttached=append(out.InitialAbort.InitialAttached,v.Name)}}
 if _,e=DecodeInitialAbort(out);e!=nil{return control.Record{},e}
 return out,nil
}

 // pendingInitialAbortScope is a pure proposal check; it does not infer
 // ownership from a ledger alone or authorize guard release.
func pendingInitialAbortScope(p config.AdaptiveProfile,boot string,prior *runtime.Record,r control.Record,s discovery.Snapshot,lan firewall.LAN,now int64)error{
 q,e:=DecodeInitialAbort(r);if e!=nil{return e}
 b:=q.Abandoned
 fp,e:=p.Fingerprint();if e!=nil{return e}
 if boot!=b.BootID||fp!=b.ProfileFingerprint||p.Name!=b.Profile||!reflect.DeepEqual(lan,b.LAN)||!reflect.DeepEqual(prior,q.Prior){return fmt.Errorf("initial abort prior, boot, profile or LAN changed")}
 l:=kernelrules.Ledger{}
 l.IPv4,e=kernelrules.ParseReserved(kernelrules.V4,s.Rules4);if e!=nil{return e}
 l.IPv6,e=kernelrules.ParseReserved(kernelrules.V6,s.Rules6);if e!=nil{return e}
 if len(l.IPv4)!=0{return fmt.Errorf("unexpected initial abort IPv4 rule")}
 known:=map[kernelrules.Rule]bool{}
 for _,v:=range q.InitialLedger.IPv6{known[v]=true}
 for _,v:=range l.IPv6{if !known[v]{return fmt.Errorf("unknown initial abort rule")}}
 switch r.Phase{
 case "activate_abort_detach":if !reflect.DeepEqual(l,q.InitialLedger){return fmt.Errorf("initial abort ledger changed before detach")}
 case "activate_abort_rules":
 default:if len(l.IPv6)!=0{return fmt.Errorf("initial abort ledger not empty")}
 }
 return nativeZeroScope(s,b.Kernel.Assignments,b.LAN,q.ZeroFingerprint,b.CommittedUnix,now,l)
}
