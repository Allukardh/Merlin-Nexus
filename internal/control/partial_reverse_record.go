package control

import (
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// PartialReverseEvidence keeps the original forward receipts in the
// enclosing partial payload. The exact origin header reconstructs its
// fingerprint; the initial ledger disambiguates an in-flight deletion.
// Initial chain shape is unique: all eight complete, desired first,
// guards second, prior detached. No native or committed state is edited.
type PartialReverseEvidence struct {
 OriginPhase string `json:"origin_phase"`
 OriginUpdatedUnix int64 `json:"origin_updated_unix"`
 Plan PartialReversePlan `json:"plan"`
 InitialLedger kernelrules.Ledger `json:"initial_ledger"`
 Receipts []StageEvidence `json:"receipts,omitempty"`
}

// PartialReverseOrigin reconstructs the immutable forward record.
// Callers must validate the enclosing journal before using it.
func(r Record)PartialReverseOrigin()(Record,error){
 if r.PartialRemoval==nil||r.PartialRemoval.Reverse==nil{return Record{},fmt.Errorf("partial reverse evidence required")}
 v:=r.PartialRemoval.Reverse
 p:=*r.PartialRemoval;p.Reverse=nil
 r.PartialRemoval=&p;r.Phase=v.OriginPhase;r.UpdatedUnix=v.OriginUpdatedUnix
 if e:=r.Validate();e!=nil{return Record{},e}
 return r,nil
}

func reversePhase(plan PartialReversePlan,rows []StageEvidence)string{
 i:=len(rows);if i>0&&rows[i-1].Status=="started"{i--}
 if i>=len(plan.Steps){return "partial_reverse_done"}
 switch plan.Steps[i].Kind{
 case "restore_rule":return "partial_reverse_rules"
 case "attach_prior","detach_desired":return "partial_reverse_swap"
 case "prove_restored":return "partial_reverse_verify"
 case "release_guard":return "partial_reverse_release"
 case "remove_desired","remove_guard":return "partial_reverse_cleanup"
 case "prove_final":return "partial_reverse_final"
 }
 return ""
}

func validateReverseInitialLedger(origin Record,l kernelrules.Ledger)error{
 if e:=l.Validate();e!=nil{return e}
 del,e:=origin.PartialRemovalDeletes();if e!=nil{return e}
 i:=0
 for _,f:=range []struct{old,keep,del,live []kernelrules.Rule}{
  {origin.Before.IPv4,origin.After.IPv4,del.IPv4,l.IPv4},
  {origin.Before.IPv6,origin.After.IPv6,del.IPv6,l.IPv6},
 }{
  known,live:=map[kernelrules.Rule]bool{},map[kernelrules.Rule]bool{}
  for _,v:=range f.old{known[v]=true}
  last:=0
  for _,v:=range f.live{if !known[v]||v.Priority<=last{return fmt.Errorf("foreign or noncanonical reverse origin rule")};last=v.Priority;live[v]=true}
  for _,v:=range f.keep{if !live[v]{return fmt.Errorf("retained reverse origin rule missing")}}
  for _,v:=range f.del{
   s:=partialStatus(origin.PartialRemoval.Rules,i);i++
   if s==""&&!live[v]||s=="deleted"&&live[v]{return fmt.Errorf("reverse origin rule contradicts forward receipt")}
  }
 }
 return nil
}

func validateReverseInitialChains(origin Record,stage PartialRemovalStageInspection)error{
 if stage.ApplyEnabled||len(stage.Chains)!=8{return fmt.Errorf("invalid reverse origin chain observation")}
 all:=append(append(append([]firewall.Chain{},origin.Firewall.Before...),origin.Firewall.After.Final...),origin.Firewall.After.Temporary...)
 if !reflect.DeepEqual(stage.Plan.Observed,all){return fmt.Errorf("reverse origin chain specifications changed")}
 for i,c:=range all{
  want:=firewall.Observation{Exists:true,Complete:true,PrefixLength:len(c.Rules)}
  if i>=3&&i<6{want.Attached=true;want.First=true;want.Position=1}
  if i>=6{want.Attached=true;want.Position=2}
  if stage.Chains[c.Name]!=want{return fmt.Errorf("reverse origin chain shape changed: %s",c.Name)}
 }
 return nil
}

// NewPartialReverseRecord is a pure proposal. The caller must obtain
// the initial observation under the control lock, revalidate typed
// native/state/route evidence and bind the exact saved forward journal
// before any future journal transition. This function does not save.
func NewPartialReverseRecord(origin Record,committedDigest string,stage PartialRemovalStageInspection)(Record,error){
 plan,e:=PlanPartialReverse(origin,committedDigest);if e!=nil{return Record{},e}
 if e=validateReverseInitialLedger(origin,stage.Plan.Ledger);e!=nil{return Record{},e}
 if e=validateReverseInitialChains(origin,stage);e!=nil{return Record{},e}
 r:=origin;p:=*origin.PartialRemoval
 initial:=kernelrules.Ledger{IPv4:append([]kernelrules.Rule(nil),stage.Plan.Ledger.IPv4...),IPv6:append([]kernelrules.Rule(nil),stage.Plan.Ledger.IPv6...)}
 p.Reverse=&PartialReverseEvidence{OriginPhase:origin.Phase,OriginUpdatedUnix:origin.UpdatedUnix,Plan:plan,InitialLedger:initial}
 r.PartialRemoval=&p;r.Phase=reversePhase(plan,nil)
 return r,r.Validate()
}

func(r Record)validatePartialReverse()error{
 v:=r.PartialRemoval.Reverse
 origin,e:=r.PartialReverseOrigin();if e!=nil{return e}
 if e=ValidatePartialReverseReceipts(origin,r.Identity.BeforeDigest,v.Plan,v.Receipts);e!=nil{return e}
 if e=validateReverseInitialLedger(origin,v.InitialLedger);e!=nil{return e}
 if r.Phase!=reversePhase(v.Plan,v.Receipts){return fmt.Errorf("partial reverse phase differs from receipt prefix")}
 return nil
}

// AdvancePartialReverseReceipt returns a new candidate record, never
// writes the journal. Only the next exact operation can start or finish;
// the future executor must independently prove its postcondition.
func AdvancePartialReverseReceipt(r Record,name,status string)(Record,error){
 if e:=r.Validate();e!=nil{return Record{},e}
 if r.PartialRemoval==nil||r.PartialRemoval.Reverse==nil{return Record{},fmt.Errorf("partial reverse journal required")}
 p:=*r.PartialRemoval;v:=*p.Reverse
 v.Receipts=append([]StageEvidence(nil),v.Receipts...)
 i:=len(v.Receipts)
 switch status{
 case "started":
  if i>=len(v.Plan.Steps)||i>0&&v.Receipts[i-1].Status!="complete"||name!=v.Plan.Steps[i].receiptName(){return Record{},fmt.Errorf("unexpected reverse receipt start")}
  v.Receipts=append(v.Receipts,StageEvidence{Name:name,Status:status})
 case "complete":
  if i==0||v.Receipts[i-1].Name!=name||v.Receipts[i-1].Status!="started"{return Record{},fmt.Errorf("unexpected reverse receipt completion")}
  v.Receipts[i-1].Status=status
 default:return Record{},fmt.Errorf("invalid reverse receipt status")
 }
 p.Reverse=&v;r.PartialRemoval=&p;r.Phase=reversePhase(v.Plan,v.Receipts)
 return r,r.Validate()
}
