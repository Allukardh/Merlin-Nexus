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
 return nil
}
