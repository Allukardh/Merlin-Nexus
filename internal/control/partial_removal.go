package control

import(
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// PartialRemovalGate supplies typed policy and native evidence, not
// commands. Audit returns the independently verified committed side.
// Persist may save only the immutable desired record in partial_persist.
type PartialRemovalGate interface{
 PreparePartial(context.Context)(Record,error)
 AuditPartial(context.Context,Record,PartialRemovalStageInspection)(string,error)
 PersistPartial(context.Context,Record)error
}

// PartialRemovalObserved explicitly starts an observed proposal (digest
// of the advisory record), or resumes an observed durable journal. No
// automatic rollback, sampling, native write or event acknowledgement.
func(c Controller)PartialRemovalObserved(ctx context.Context,runner systemio.Runner,g PartialRemovalGate,digest string,resume bool)(out ForwardResult,err error){
 if runner==nil||g==nil||digest==""{return out,fmt.Errorf("observed partial removal adapters required")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return out,e}
 defer func(){err=errors.Join(err,lock.Release())}()
 fail:=func(e error)(ForwardResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 pending,e:=c.Journal.Load();if e!=nil{return fail(e)}
 var r Record
 savedDigest:=""
 if resume{
  if e=checkObservedJournal(pending,&digest);e!=nil{return fail(e)}
  r=*pending
  if r.PartialRemoval==nil{return fail(fmt.Errorf("pending partial removal required"))}
  savedDigest=digest
 }else{
  if pending!=nil{return fail(ErrRecoveryRequired)}
  r,e=g.PreparePartial(ctx);if e!=nil{return out,e}
  x,e:=RecordFingerprint(r);if e!=nil{return out,e}
  if x!=digest||r.PartialRemoval==nil||r.Phase!="partial_prepare"||len(r.Stages)!=0{return out,fmt.Errorf("observed partial proposal differs")}
  if _,e=InspectPartialRemovalStage(ctx,runner,r);e!=nil{return out,e}
 }
 checkSaved:=func()error{
  j,e:=c.Journal.Load();if e!=nil{return e}
  if savedDigest==""{if j!=nil{return fmt.Errorf("unexpected pending journal")};return nil}
  return checkObservedJournal(j,&savedDigest)
 }
 save:=func()error{
  if e:=ctx.Err();e!=nil{return e}
  if e:=checkSaved();e!=nil{return e}
  if e:=c.Journal.Save(r);e!=nil{return e}
  got,e:=c.Journal.Load();if e!=nil{return e};if got==nil{return fmt.Errorf("partial journal disappeared")}
  r.UpdatedUnix=got.UpdatedUnix
  x,e:=RecordFingerprint(r);if e!=nil{return e}
  y,e:=RecordFingerprint(*got);if e!=nil{return e}
  if x!=y{return fmt.Errorf("partial journal changed after save")}
  r=*got;savedDigest=y
  return nil
 }
 if !resume{if e=save();e!=nil{return fail(e)}}
 check:=func()(PartialRemovalStageInspection,string,error){
  var v PartialRemovalStageInspection
  if e:=ctx.Err();e!=nil{return v,"",e}
  if e:=checkSaved();e!=nil{return v,"",e}
  v,e:=InspectPartialRemovalStage(ctx,runner,r);if e!=nil{return v,"",e}
  side,e:=g.AuditPartial(ctx,r,v);if e!=nil{return v,"",e}
  if side=="after"{if r.Phase!="partial_persist"&&r.Phase!="partial_release"&&r.Phase!="partial_cleanup"{return v,"",fmt.Errorf("premature partial committed state")};out.Committed=true}else if side!="before"||r.Phase=="partial_release"||r.Phase=="partial_cleanup"{return v,"",fmt.Errorf("invalid partial committed side")}
  if e=checkSaved();e!=nil{return v,"",e}
  return v,side,ctx.Err()
 }
 audit:=func()error{_,_,e:=check();return e}
 phase:=func(p string)error{if e:=audit();e!=nil{return e};r.Phase=p;return save()}
 d:=firewall.Driver{Runner:runner}
 if e=audit();e!=nil{return fail(e)}
 if r.Phase=="partial_prepare"{
  all,e:=r.plannedChains();if e!=nil{return fail(e)}
  for i,v:=range all{
   if e=audit();e!=nil{return fail(e)}
   if partialStatus(r.Stages,i)=="created_complete"{continue}
   if i==len(r.Stages){if e=r.updateStage(v,"started");e!=nil{return fail(e)};if e=save();e!=nil{return fail(e)}}
   if e=audit();e!=nil{return fail(e)}
   created,se:=d.StageTracked(ctx,v)
   status:="uncertain";if created{status="created_partial";if se==nil{status="created_complete"}}
   if e=r.updateStage(v,status);e!=nil{return fail(e)}
   // Creation confirmation must be durable before a full inspection can
   // accept the new object. Failure leaves ambiguous creation blocked.
   if e=save();e!=nil{return fail(errors.Join(e,se))}
   if se!=nil{return fail(se)}
   if e=audit();e!=nil{return fail(e)}
  }
  if e=phase("partial_guard");e!=nil{return fail(e)}
 }
 // A receipt slice is fetched on each use because save reloads r.
 operate:=func(i int,name,done string,rows func()*[]StageEvidence,op func(PartialRemovalStageInspection)error,verified func(PartialRemovalStageInspection)bool)error{
  if e:=audit();e!=nil{return e}
  if partialStatus(*rows(),i)==done{return nil}
  if i==len(*rows()){*rows()=append(*rows(),StageEvidence{Name:name,Status:"started"});if e:=save();e!=nil{return e}}
  v,_,e:=check();if e!=nil{return e}
  if !verified(v){if e=op(v);e!=nil{return e}}
  v,_,e=check();if e!=nil{return e}
  if !verified(v){return fmt.Errorf("partial operation not verified: %s",name)}
  (*rows())[i].Status=done
  return save()
 }
 chainOp:=func(i int,v firewall.Chain,done string,rows func()*[]StageEvidence)error{
  return operate(i,v.Name,done,rows,func(o PartialRemovalStageInspection)error{
   switch done{case "attached":return d.AttachFirst(ctx,v);case "removed":return d.RemoveDetachedChecked(ctx,v,audit);default:return d.Detach(ctx,v)}
  },func(o PartialRemovalStageInspection)bool{
   c:=o.Chains[v.Name];switch done{case "attached":return c.Attached;case "removed":return !c.Exists;default:return !c.Attached}
  })
 }
 if r.Phase=="partial_guard"{
  for i,v:=range r.Firewall.After.Temporary{if e=chainOp(i,v,"attached",func()*[]StageEvidence{return &r.PartialRemoval.Guards});e!=nil{return fail(e)}}
  if e=phase("partial_swap");e!=nil{return fail(e)}
 }
 if r.Phase=="partial_swap"{
  rows:=func()*[]StageEvidence{return &r.PartialRemoval.Swap}
  for i,v:=range r.Firewall.After.Final{
   if e=chainOp(2*i,v,"attached",rows);e!=nil{return fail(e)}
   if e=chainOp(2*i+1,r.Firewall.Before[i],"detached",rows);e!=nil{return fail(e)}
  }
  if e=phase("partial_rules");e!=nil{return fail(e)}
 }
 if r.Phase=="partial_rules"{
  del,e:=r.PartialRemovalDeletes();if e!=nil{return fail(e)}
  for i,v:=range append(append([]kernelrules.Rule{},del.IPv4...),del.IPv6...){
   live:=func(o PartialRemovalStageInspection)[]kernelrules.Rule{if v.Family==kernelrules.V4{return o.Plan.Ledger.IPv4};return o.Plan.Ledger.IPv6}
   if e=operate(i,partialRuleName(v),"deleted",func()*[]StageEvidence{return &r.PartialRemoval.Rules},func(o PartialRemovalStageInspection)error{
    old:=live(o);var want []kernelrules.Rule
    for _,x:=range old{if x!=v{want=append(want,x)}}
    if len(old)-len(want)!=1{return fmt.Errorf("partial removal rule not exact")}
    return kernelrules.Reconcile(ctx,runner,v.Family,old,want)
   },func(o PartialRemovalStageInspection)bool{for _,x:=range live(o){if x==v{return false}};return true});e!=nil{return fail(e)}
  }
  if e=phase("partial_verify");e!=nil{return fail(e)}
 }
 if r.Phase=="partial_verify"{if e=phase("partial_persist");e!=nil{return fail(e)}}
 if r.Phase=="partial_persist"{
  _,side,e:=check();if e!=nil{return fail(e)}
  if side=="before"{if e=g.PersistPartial(ctx,r);e!=nil{return fail(e)}}
  _,side,e=check();if e!=nil{return fail(e)}
  if side!="after"{return fail(fmt.Errorf("partial desired state not persisted"))}
  if e=phase("partial_release");e!=nil{return fail(e)}
 }
 if r.Phase=="partial_release"{
  for i,v:=range r.Firewall.After.Temporary{if e=chainOp(i,v,"released",func()*[]StageEvidence{return &r.PartialRemoval.Released});e!=nil{return fail(e)}}
  if e=phase("partial_cleanup");e!=nil{return fail(e)}
 }
 if r.Phase!="partial_cleanup"{return fail(fmt.Errorf("unexpected partial phase"))}
 for i,v:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){
  if e=chainOp(i,v,"removed",func()*[]StageEvidence{return &r.PartialRemoval.Removed});e!=nil{return fail(e)}
 }
 o,side,e:=check();if e!=nil{return fail(e)}
 if side!="after"||!reflect.DeepEqual(o.Plan.Ledger,r.After)||!reflect.DeepEqual(o.Plan.Observed,r.Firewall.After.Final){return fail(fmt.Errorf("partial final evidence differs"))}
 if e=checkSaved();e!=nil{return fail(e)}
 if e=c.Journal.clear();e!=nil{return fail(e)}
 out.Complete=true
 return out,nil
}
