package control

import(
 "context"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)
type GuardEvidence struct{
 Name string `json:"name"`
 Recorded string `json:"recorded"`
 Observed firewall.Observation `json:"observed"`
 Assessment string `json:"assessment"`
 Issue string `json:"issue,omitempty"`
}
// AssessForwardGuards is diagnostic only. Matching shape and receipt
// cannot prove current ownership or authorize recovery.
func(r Record)AssessForwardGuards(ctx context.Context,d firewall.Driver)[]GuardEvidence{
 if r.Forward==nil||r.Firewall==nil{return nil}
 if e:=r.Validate();e!=nil{return []GuardEvidence{{Assessment:"invalid_journal",Issue:e.Error()}}}
 var out []GuardEvidence
 for i,c:=range r.Firewall.After.Temporary{
  v:=GuardEvidence{Name:c.Name,Recorded:"legacy_unrecorded"}
  if r.Forward.GuardProtocol{
   v.Recorded="not_started"
   if i<len(r.Forward.Guards){v.Recorded=r.Forward.Guards[i].Status}
  }
  o,e:=d.Inspect(ctx,c);v.Observed=o
  switch{
  case e!=nil:v.Assessment="foreign_or_unreadable";v.Issue=e.Error()
  case r.Phase=="forward_cleanup"&&!o.Attached:v.Assessment="cleanup_detached_or_absent"
  case r.Phase=="forward_release"&&o.Complete&&!o.Attached:v.Assessment="release_detached"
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
