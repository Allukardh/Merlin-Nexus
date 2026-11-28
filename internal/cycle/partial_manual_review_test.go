package cycle

import (
 "context"
 "encoding/json"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "testing"
)

func TestManualPartialOperatorReviewInitial(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  n:=f.k.writes;raw:=files.raw
  availability:=DescribeManualPartialAvailability(life)
  if availability.ApplyEnabled||availability.Status!="initial_inspection_required"||!reflect.DeepEqual(availability.Options,[]ManualPartialOption{manualOption(SelectManualPartialInitial)})||availability.Mode!=""{t.Fatal(availability)}
  obs,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
  review,e:=ReviewManualPartialEvidence(obs.Evidence,obs.Fingerprint)
  if e!=nil||review.ApplyEnabled||!review.RecordedEvidenceOnly||!review.FreshProofRequired||review.NativeSelectionReverted||review.WorkerEventsAcknowledged||!review.FullScopeRouteProof||review.ProofBoundary!="before"||review.Mode!=v.Initial.Removal.Plan.Scope.Mode||review.RetainedDevicesProved!=1||review.RemovedDevicesProved!=1||review.Option.Operation!=ManualPartialForwardStart{t.Fatal(review,e)}
  b,e:=json.Marshal(review);if e!=nil{t.Fatal(e)}
  for _,s:=range []string{"192.0.2.","02:00:00:00:00:","2001:db8:","wgc1","wgc2","target4","target6","boot_id","iptables"}{if strings.Contains(string(b),s){t.Fatal("summary leaked raw evidence",s)}}
  confirm:=ManualPartialConfirmation{Operation:review.Option.Operation,Fingerprint:review.Fingerprint,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}
  if e=ValidateManualPartialConfirmation(obs.Evidence,obs.Fingerprint,confirm);e!=nil{t.Fatal(e)}
  for _,bad:=range []ManualPartialConfirmation{{},{Operation:confirm.Operation,Fingerprint:confirm.Fingerprint,AcknowledgeFreshProofRequired:true},{Operation:ManualPartialReverseStart,Fingerprint:confirm.Fingerprint,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true},{Operation:confirm.Operation,Fingerprint:"stale",AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}}{
   if e=ValidateManualPartialConfirmation(obs.Evidence,obs.Fingerprint,bad);e==nil{t.Fatal("bad confirmation accepted",bad)}
  }
  v.Initial.Removal.Routes.Retained.Devices[0].IPv4.Verified=false
  forged,e:=EncodeManualPartialEvidence(v);if e!=nil{t.Fatal(e)}
  if got,e:=ReviewManualPartialEvidence(forged.Evidence,forged.Fingerprint);e==nil||!reflect.DeepEqual(got,ManualPartialReview{}){t.Fatal(got,e)}
  if f.k.writes!=n||files.raw!=raw{t.Fatal("offline review mutated state")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 }
}

func TestManualPartialOperatorReviewPendingChoices(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
 opts:=DescribeManualPartialAvailability(life)
 if opts.ApplyEnabled||opts.Status!="pending_inspection_required"||opts.Phase!="partial_rules"||opts.CommittedSide!="before"||!reflect.DeepEqual(opts.Options,[]ManualPartialOption{manualOption(SelectManualPartialForward),manualOption(SelectManualPartialReverseStart)}){t.Fatal(opts)}
 // A display must never turn a forged offered choice into a recommendation.
 for _,kind:=range []string{"forward_only","unknown_phase","duplicate","after","apply"}{
  i:=life;d:=*life.Partial;i.Partial=&d
  switch kind{case "forward_only":d.Mode=RetirementForwardOnly;case "unknown_phase":d.Phase="unknown";i.PendingPhase=d.Phase;case "duplicate":d.Inspections=[]string{"inspect_forward","inspect_reverse_start","inspect_reverse_start"};case "after":d.CommittedSide="after";case "apply":d.ApplyEnabled=true}
  if got:=DescribeManualPartialAvailability(i);got.ApplyEnabled||len(got.Options)!=0{t.Fatal(kind,got)}
 }
 raw:=files.raw;n:=f.k.writes;j,_:=expandedPending(t,f,"partial_rules")
 dir:=t.TempDir();if e=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 exported:=func(obs ManualPartialObservation,name string)ManualPartialObservation{
  t.Helper();v,e:=ExportManualPartialEvidence(dir,name,obs);if e!=nil||!v.Published||!v.Durable||v.ApplyEnabled||v.Fingerprint!=obs.Fingerprint{t.Fatal(v,e)}
  data,e:=os.ReadFile(filepath.Join(dir,name));if e!=nil||len(data)!=v.CanonicalBytes{t.Fatal(e)}
  return ManualPartialObservation{Evidence:data,Fingerprint:v.Fingerprint}
 }
 for _,s:=range []ManualPartialSelection{SelectManualPartialForward,SelectManualPartialReverseStart}{
  obs,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,s)
  obs=exported(obs,string(s)+".json")
  review,e:=ReviewManualPartialEvidence(obs.Evidence,obs.Fingerprint)
  if e!=nil||review.ApplyEnabled||review.FullScopeRouteProof||review.ProofBoundary!="retained_only"||review.RemovedDevicesProved!=0||review.RetainedDevicesProved!=1||review.Option.Selection!=s||review.Phase!="partial_rules"{t.Fatal(review,e)}
  if s==SelectManualPartialForward{v.Pending.Forward.ProofBoundary="after"}else{v.Pending.Reverse.ProofBoundary="restored"}
  forged,e:=EncodeManualPartialEvidence(v);if e!=nil{t.Fatal(e)}
  if got,e:=ReviewManualPartialEvidence(forged.Evidence,forged.Fingerprint);e==nil||!reflect.DeepEqual(got,ManualPartialReview{}){t.Fatal(got,e)}
 }
 if f.k.writes!=n||files.raw!=raw{t.Fatal("offline review mutated state")}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
 // Review reverse resume after an actual interrupted restoration.
 obs,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseStart)
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"{panic("review interruption")}}
 func(){defer func(){if recover()!="review interruption"{t.Fatal("expected interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,obs.Evidence,obs.Fingerprint)}()
 r.after=nil
 life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if got:=DescribeManualPartialAvailability(life);got.ApplyEnabled||!reflect.DeepEqual(got.Options,[]ManualPartialOption{manualOption(SelectManualPartialReverseResume)}){t.Fatal(got)}
 obs,_=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseResume)
 obs=exported(obs,"reverse-resume.json")
 review,e:=ReviewManualPartialEvidence(obs.Evidence,obs.Fingerprint)
 if e!=nil||review.ProofBoundary!="retained_only"||review.Option.Operation!=ManualPartialReverseResume||review.FullScopeRouteProof||review.ApplyEnabled{t.Fatal(review,e)}
 done,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseResume,obs.Evidence,obs.Fingerprint)
 if e!=nil||!done.Complete{t.Fatal(done,e)}
 assertPartialReverseDone(t,f,prior,*a.Plan)
}
