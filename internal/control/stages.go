package control

import(
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)
// StageEvidence is historical creation evidence, not a claim that the
// object still exists. A crash after -N but before confirmation remains
// ambiguous and must never authorize deletion merely by matching shape.
type StageEvidence struct{
 Name string `json:"name"`
 Status string `json:"status"`
}
func finalStage(s string)bool{return s=="created_complete"||s=="created_partial"||s=="uncertain"}
func(r Record) plannedChains()([]firewall.Chain,error){
 if r.Firewall==nil{
  if len(r.Stages)!=0{return nil,fmt.Errorf("stage evidence without firewall plan")};return nil,nil
 }
 all:=append(append([]firewall.Chain{},r.Firewall.After.Final...),r.Firewall.After.Temporary...)
 seen:=map[string]bool{}
 for _,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),all...){
  if e:=c.Validate();e!=nil{return nil,e}
  if seen[c.Name]{return nil,fmt.Errorf("duplicate journal chain %s",c.Name)}
  seen[c.Name]=true
 }
 return all,nil
}
func(r Record)validateStages()error{
 all,e:=r.plannedChains();if e!=nil{return e}
 if len(r.Stages)>len(all){return fmt.Errorf("too many chain stages")}
 for i,s:=range r.Stages{
  if s.Name!=all[i].Name||(s.Status!="started"&&!finalStage(s.Status)){return fmt.Errorf("invalid ordered chain evidence")}
  if i<len(r.Stages)-1&&s.Status!="created_complete"{return fmt.Errorf("stage advanced after incomplete creation")}
 }
 return nil
}
func(r *Record)updateStage(c firewall.Chain,status string)error{
 all,e:=r.plannedChains();if e!=nil{return e}
 if status=="started"{
  i:=len(r.Stages)
  if i>=len(all)||!reflect.DeepEqual(c,all[i])||(i>0&&r.Stages[i-1].Status!="created_complete"){return fmt.Errorf("unexpected stage start")}
  r.Stages=append(r.Stages,StageEvidence{Name:c.Name,Status:status})
 }else{
  i:=len(r.Stages)-1
  if i<0||!finalStage(status)||!reflect.DeepEqual(c,all[i])||r.Stages[i].Status!="started"{return fmt.Errorf("unexpected stage completion")}
  r.Stages[i].Status=status
 }
 return r.validateStages()
}
type ChainEvidence struct{
 Name string `json:"name"`
 Recorded string `json:"recorded"`
 Observed firewall.Observation `json:"observed"`
 Assessment string `json:"assessment"`
 Issue string `json:"issue,omitempty"`
}
// AssessChains is diagnostic only. It never authorizes adoption, cleanup,
// guard removal, or an automated rollback based on matching chain shape.
func(r Record)AssessChains(ctx context.Context,d firewall.Driver)[]ChainEvidence{
 all,e:=r.plannedChains();if e!=nil{return []ChainEvidence{{Assessment:"invalid_journal",Issue:e.Error()}}}
 var out []ChainEvidence
 add:=func(c firewall.Chain,recorded string){
  v:=ChainEvidence{Name:c.Name,Recorded:recorded}
  o,err:=d.Inspect(ctx,c);v.Observed=o
  switch{
  case err!=nil:v.Assessment="foreign_or_unreadable";v.Issue=err.Error()
  case !o.Exists:v.Assessment="absent"
  case recorded=="started"||recorded=="uncertain"||recorded=="not_started":v.Assessment="ownership_unconfirmed"
  case !o.Complete:v.Assessment="recorded_exact_partial_prefix"
  case o.Attached:v.Assessment="recorded_exact_attached"
  default:v.Assessment="recorded_exact_detached"
  }
  out=append(out,v)
 }
 if r.Firewall!=nil{for _,c:=range r.Firewall.Before{add(c,"prior_committed_spec")}}
 for i,c:=range all{
  status:="not_started";if i<len(r.Stages){status=r.Stages[i].Status}
  add(c,status)
 }
 return out
}
