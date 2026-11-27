package control

import(
 "context"
 "strings"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)
type GuardEvidence struct{
 Name string `json:"name"`
 Recorded string `json:"recorded"`
 Observed firewall.Observation `json:"observed"`
 Assessment string `json:"assessment"`
 Issue string `json:"issue,omitempty"`
}
// AssessGuards is diagnostic only. Matching shape and receipt
// cannot prove current ownership or authorize recovery.
func(r Record)AssessGuards(ctx context.Context,d firewall.Driver)[]GuardEvidence{
 if r.Firewall==nil||(r.Forward==nil&&r.Retirement==nil&&r.Activation==nil&&!strings.HasPrefix(r.Phase,"repair_")){return nil}
 if e:=r.Validate();e!=nil{return []GuardEvidence{{Assessment:"invalid_journal",Issue:e.Error()}}}
 var out []GuardEvidence
 protocol:=false;var receipts []StageEvidence
 if r.Forward!=nil{protocol=r.Forward.GuardProtocol;receipts=r.Forward.Guards}
 if r.Activation!=nil{protocol=true;receipts=r.Activation.Guards}
 if r.Retirement!=nil{protocol=true;receipts=r.Retirement.Guards}
 if r.Repair!=nil{protocol=true;receipts=r.Repair.Guards}
 for i,c:=range r.Firewall.After.Temporary{
  v:=GuardEvidence{Name:c.Name,Recorded:"legacy_unrecorded"}
  if protocol{
   v.Recorded="not_started"
   if i<len(receipts){v.Recorded=receipts[i].Status}
  }
  o,e:=d.Inspect(ctx,c);v.Observed=o
  switch{
  case e!=nil:v.Assessment="foreign_or_unreadable";v.Issue=e.Error()
  case strings.HasSuffix(r.Phase,"_cleanup")&&!o.Attached:v.Assessment="cleanup_detached_or_absent"
  case strings.HasSuffix(r.Phase,"_release")&&o.Complete&&!o.Attached:v.Assessment="release_detached"
  case v.Recorded=="attached"&&!o.Attached:v.Assessment="confirmed_jump_missing"
  case v.Recorded=="not_started"&&o.Attached:v.Assessment="unrecorded_jump"
  case o.Attached&&o.Complete:v.Assessment="exact_attached_order_unverified"
  case !o.Exists:v.Assessment="absent"
  case !o.Complete:v.Assessment="partial"
  default:v.Assessment="exact_detached"
  }
  out=append(out,v)
 }
 return out
}
