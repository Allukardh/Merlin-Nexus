package control

import(
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "fmt"
 "strings"
)

// ForwardPayload stores both immutable runtime records in the shared
// journal. Raw JSON avoids a runtime/control import cycle. The cycle
// adapter must independently decode and validate the typed records and
// canonical policy before any write. Digests are integrity checks, not
// authentication or proof of kernel ownership.
type ForwardPayload struct{
 Before json.RawMessage `json:"before"`
 After json.RawMessage `json:"after"`
 // GuardProtocol distinguishes new receipts from older preview journals.
 GuardProtocol bool `json:"guard_protocol,omitempty"`
 Guards []StageEvidence `json:"guards,omitempty"`
}
func compactDigest(raw json.RawMessage)(string,error){
 var b bytes.Buffer
 if e:=json.Compact(&b,raw);e!=nil{return "",e}
 if b.Len()==0||b.Bytes()[0]!='{'{return "",fmt.Errorf("forward record must be object")}
 h:=sha256.Sum256(b.Bytes());return hex.EncodeToString(h[:]),nil
}
func(r Record)validateForward()error{
 isForward:=strings.HasPrefix(r.Phase,"forward_")
 if isForward!=(r.Forward!=nil){return fmt.Errorf("forward journal phase/payload mismatch")}
 if !isForward{return nil}
 if r.Identity==nil||r.Identity.BeforeAbsent||r.Firewall==nil||r.Transition.PreviousIntentFingerprint==""||r.Identity.BeforeDigest==r.Identity.AfterDigest||r.Result!=nil{return fmt.Errorf("incomplete forward identity")}
 a,e:=compactDigest(r.Forward.Before);if e!=nil{return e}
 b,e:=compactDigest(r.Forward.After);if e!=nil{return e}
 if a!=r.Identity.BeforeDigest||b!=r.Identity.AfterDigest{return fmt.Errorf("forward payload digest mismatch")}
 if len(r.Firewall.Before)!=3||len(r.Firewall.After.Final)!=3||len(r.Firewall.After.Temporary)!=2||len(r.Firewall.After.AffectedMACs)==0{return fmt.Errorf("incomplete forward firewall plan")}
 if e:=r.validateForwardGuards();e!=nil{return e}
 // After staging, all objects must have confirmed creation.
 if r.Phase!="forward_prepare"{
  all,e:=r.plannedChains();if e!=nil{return e}
  if len(r.Stages)!=len(all){return fmt.Errorf("incomplete forward stages")}
  for _,s:=range r.Stages{if s.Status!="created_complete"{return fmt.Errorf("unconfirmed forward stage")}}
 }
 return nil
}

func(r Record)validateForwardGuards()error{
 f:=r.Forward
 if !f.GuardProtocol{
  if len(f.Guards)!=0{return fmt.Errorf("guard receipts without protocol")}
  return nil // older preview records: no early guard resume
 }
 if len(f.Guards)>2{return fmt.Errorf("too many guard receipts")}
 if r.Phase=="forward_prepare"&&len(f.Guards)!=0{return fmt.Errorf("premature guard receipt")}
 for i,v:=range f.Guards{
  if v.Name!=r.Firewall.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(f.Guards)-1&&v.Status!="attached"){return fmt.Errorf("invalid guard receipt")}
 }
 if r.Phase!="forward_prepare"&&r.Phase!="forward_guard"{
  if len(f.Guards)!=2||f.Guards[1].Status!="attached"{return fmt.Errorf("incomplete guard receipts")}
 }
 return nil
}
