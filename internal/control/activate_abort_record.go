package control

import(
 "fmt"
 "reflect"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// InitialAbortEvidence preserves the original activation journal without
// redefining its selected payload as an active committed prior. The new
// explicit zero selection is a separate intent. InitialLedger is the
// observed known subset at the moment of proposal, never a desired ledger.
type InitialAbortEvidence struct{
 OriginalPhase string `json:"original_phase"`
 OriginalUpdatedUnix int64 `json:"original_updated_unix"`
 OriginalFingerprint string `json:"original_fingerprint"`
 ZeroFingerprint string `json:"zero_fingerprint"`
 InitialLedger kernelrules.Ledger `json:"initial_ledger"`
 InitialAttached []string `json:"initial_attached,omitempty"`
 Detached []StageEvidence `json:"detached,omitempty"`
 Released []StageEvidence `json:"released,omitempty"`
 Removed []StageEvidence `json:"removed,omitempty"`
}
func IsInitialAbortPhase(phase string)bool{return strings.HasPrefix(phase,"activate_abort_")}

// OriginalInitialActivation reconstructs the exact validated source
// journal. The fingerprint includes original creation/guard receipts.
// No abort phase is accepted by the ordinary activation executor.
func OriginalInitialActivation(r Record)(Record,error){
 if r.InitialAbort==nil||!IsInitialAbortPhase(r.Phase){return Record{},fmt.Errorf("initial abort evidence required")}
 v:=r.InitialAbort
 if !GuardedInitialAbortPhase(v.OriginalPhase)||v.OriginalUpdatedUnix<=0||v.OriginalFingerprint==""||v.ZeroFingerprint==""||v.ZeroFingerprint==r.Transition.IntentFingerprint{return Record{},fmt.Errorf("invalid initial abort origin or zero intent")}
 original:=r
 original.InitialAbort=nil
 original.Phase=v.OriginalPhase
 original.UpdatedUnix=v.OriginalUpdatedUnix
 x,e:=RecordFingerprint(original);if e!=nil{return Record{},e}
 if x!=v.OriginalFingerprint{return Record{},fmt.Errorf("initial abort original fingerprint mismatch")}
 return original,nil
}

func(r Record)validateInitialAbort()error{
 if IsInitialAbortPhase(r.Phase)!=(r.InitialAbort!=nil){return fmt.Errorf("initial abort phase/evidence mismatch")}
 if r.InitialAbort==nil{return nil}
 if r.Activation==nil||r.Identity==nil||len(r.Cancellation)!=0{return fmt.Errorf("invalid initial abort payload")}
 original,e:=OriginalInitialActivation(r);if e!=nil{return e}
 l:=r.InitialAbort.InitialLedger
 if e=l.Validate();e!=nil{return e}
 if len(l.IPv4)!=0{return fmt.Errorf("initial abort cannot own IPv4 overlay")}
 known:=map[kernelrules.Rule]bool{}
 for _,v:=range original.After.IPv6{known[v]=true}
 last:=0
 for _,v:=range l.IPv6{if !known[v]||v.Priority<=last{return fmt.Errorf("noncanonical or foreign initial abort ledger")};last=v.Priority}
 if original.Phase!="activate_rules"&&!reflect.DeepEqual(l,original.After){return fmt.Errorf("initial abort origin ledger incomplete")}
 return r.validateInitialAbortReceipts(original)
}

func(r Record)validateInitialAbortReceipts(original Record)error{
 v:=r.InitialAbort
 // Original activation attaches finals in the canonical order. We only
 // admit an observed prefix, not arbitrary externally reconstructed jumps.
 finals:=original.Firewall.After.Final
 if len(v.InitialAttached)>len(finals)||original.Phase=="activate_rules"&&len(v.InitialAttached)!=0||original.Phase=="activate_verify"&&len(v.InitialAttached)!=len(finals){return fmt.Errorf("initial abort original attached scope invalid")}
 for i,n:=range v.InitialAttached{if n!=finals[i].Name{return fmt.Errorf("initial abort attached prefix invalid")}}
 ordered:=func(receipts []StageEvidence,names []string,done string)error{
  if len(receipts)>len(names){return fmt.Errorf("too many initial abort receipts")}
  for i,s:=range receipts{
   if s.Name!=names[i]||(s.Status!="started"&&s.Status!=done)||(i<len(receipts)-1&&s.Status!=done){return fmt.Errorf("invalid initial abort ordered receipt")}
  }
  return nil
 }
 complete:=func(receipts []StageEvidence,n int,done string)bool{return len(receipts)==n&&(n==0||receipts[n-1].Status==done)}
 var guards,all []string
 for _,c:=range original.Firewall.After.Temporary{guards=append(guards,c.Name)}
 for _,c:=range finals{all=append(all,c.Name)}
 all=append(all,guards...)
 if e:=ordered(v.Detached,v.InitialAttached,"detached");e!=nil{return e}
 if e:=ordered(v.Released,guards,"released");e!=nil{return e}
 if e:=ordered(v.Removed,all,"removed");e!=nil{return e}
 if r.Phase!="activate_abort_detach"&&!complete(v.Detached,len(v.InitialAttached),"detached"){return fmt.Errorf("initial abort detach receipts incomplete")}
 if r.Phase!="activate_abort_release"&&r.Phase!="activate_abort_cleanup"&&len(v.Released)!=0{return fmt.Errorf("premature initial abort release receipts")}
 if r.Phase!="activate_abort_cleanup"&&len(v.Removed)!=0{return fmt.Errorf("premature initial abort cleanup receipts")}
 if r.Phase=="activate_abort_cleanup"&&!complete(v.Released,len(guards),"released"){return fmt.Errorf("initial abort release receipts incomplete")}
 return nil
}
