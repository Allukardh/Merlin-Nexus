package cycle

import (
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Fixture-only reversal of a real interrupted forward transaction. Each
// operation is manually performed after the read-only observer accepts
// the started receipt. The fixture also persists and inspects each reverse
// receipt; it is not a reverse executor.
func TestPartialReverseStageAllBoundaries(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil||v.Plan==nil{t.Fatal(v,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;f.k.nativeReturnWrong6=true}}
 result,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)
 if !errors.Is(e,control.ErrRecoveryRequired)||result.Committed||result.Complete{t.Fatal(result,e)}
 origin,_:=expandedPending(t,f,"partial_verify")
 digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
 plan,e:=control.PlanPartialReverse(origin,digest);if e!=nil{t.Fatal(e)}
 rows:=[]control.StageEvidence{}
 observe:=func()(control.PartialRemovalStageInspection,error){
  t.Helper();n:=f.k.writes
  o,e:=control.InspectPartialReverseStage(ctx,f.k,origin,digest,plan,rows)
  if f.k.writes!=n||o.ApplyEnabled{t.Fatal("reverse observation mutated kernel")}
  return o,e
 }
 mustObserve:=func()control.PartialRemovalStageInspection{t.Helper();o,e:=observe();if e!=nil{t.Fatal(e,rows)};return o}
 d:=firewall.Driver{Runner:f.k}
 chains:=map[string]firewall.Chain{}
 for _,group:=range [][]firewall.Chain{origin.Firewall.Before,origin.Firewall.After.Final,origin.Firewall.After.Temporary}{for _,c:=range group{chains[c.Name]=c}}
 del,e:=origin.PartialRemovalDeletes();if e!=nil||len(del.IPv4)!=1||len(del.IPv6)!=0{t.Fatal(del,e)}
 first:=mustObserve()
 // Losing any retained rule is never acceptable, even at an otherwise
 // eligible origin. Repair the external interference in the fixture only.
 retained:=origin.After.IPv6[0];rules:=f.k.rules["-6"];old:=rules[retained.Priority];delete(rules,retained.Priority)
 if _,e=observe();e==nil{t.Fatal("missing retained rule accepted")};rules[retained.Priority]=old
 // Missing guard or premature prior attachment must likewise be refused.
 guard:=origin.Firewall.After.Temporary[0]
 if e=d.Detach(ctx,guard);e!=nil{t.Fatal(e)}
 if _,e=observe();e==nil{t.Fatal("lost guard accepted")}
 // Restore exact original jump position in the simulator (new first).
 if e=d.AttachFirst(ctx,guard);e!=nil{t.Fatal(e)}
 next:=origin.Firewall.After.Final[0]
 if e=d.Detach(ctx,next);e!=nil{t.Fatal(e)};if e=d.AttachFirst(ctx,next);e!=nil{t.Fatal(e)}
 if o:=mustObserve();!reflect.DeepEqual(o,first){t.Fatal("fixture did not restore origin")}
 rev,e:=control.NewPartialReverseRecord(origin,digest,first);if e!=nil{t.Fatal(e)}
 persist:=func(candidate control.Record)control.Record{
  t.Helper();if e:=f.ctl.Journal.Save(candidate);e!=nil{t.Fatal(e)}
  saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(saved,e)}
  return *saved
 }
 rev=persist(rev)
 pending:=func(want string){
  t.Helper();x,e:=control.RecordFingerprint(rev);if e!=nil{t.Fatal(e)}
  n:=f.k.writes;out,e:=g.InspectPendingPartialReverse(ctx,f.ctl,p,x)
  if e!=nil||!out.EvidenceComplete||out.ProofBoundary!=want||out.ApplyEnabled||out.JournalFingerprint!=x||f.k.writes!=n{t.Fatal(out,e)}
  if want=="restored"&&!out.Restored.Complete{t.Fatal(out)}
  life,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p)
  if e!=nil||life.Proposal.Action!="blocked"||life.Proposal.NeedsSample||life.Proposal.ApplyEnabled||life.Partial==nil||life.PendingDigest!=x||life.Partial.JournalFingerprint!=x||life.Partial.Phase!=rev.Phase||life.Partial.CommittedSide!="before"||life.Partial.ApplyEnabled||!life.Partial.StructuralComplete||!reflect.DeepEqual(life.Partial.Inspections,[]string{"inspect_reverse_resume"})||f.k.writes!=n{t.Fatal(rev.Phase,life,e)}

 }
 boundary:=func()string{if rev.Phase=="partial_reverse_rules"||rev.Phase=="partial_reverse_swap"{return "retained_only"};return "restored"}
 pending("retained_only")
 for i,s:=range plan.Steps{
  rows=append(rows,control.StageEvidence{Name:s.Kind+"/"+s.Name,Status:"started"})
  o:=mustObserve()
  rev,e=control.AdvancePartialReverseReceipt(rev,s.Kind+"/"+s.Name,"started");if e!=nil{t.Fatal(e)};rev=persist(rev)
  pending(boundary())
  n:=f.k.writes
  bound,e:=control.BindPartialReverseOperation(rev,o);if e!=nil||bound.Step!=s||bound.AlreadyApplied||f.k.writes!=n{t.Fatal(bound,e)}
  proof:=s.Kind=="prove_restored"||s.Kind=="prove_final"
  required:=proof||s.Kind=="release_guard"||s.Kind=="remove_desired"||s.Kind=="remove_guard"
  if bound.RequiresRestoredProof!=required{t.Fatal("incorrect proof gate",bound)}
  if s.Kind=="restore_rule"{
   if bound.Rule==nil||*bound.Rule!=del.IPv4[0]||!reflect.DeepEqual(bound.RuleBefore,o.Plan.Ledger.IPv4)||!reflect.DeepEqual(bound.RuleAfter,origin.Before.IPv4){t.Fatal(bound)}
  }else if !proof{if bound.Chain==nil||!reflect.DeepEqual(*bound.Chain,chains[s.Name]){t.Fatal(bound)}}else if bound.Chain!=nil||bound.Rule!=nil{t.Fatal("proof has a mutation target")}
  if s.Kind=="release_guard"&&s.Name==origin.Firewall.After.Temporary[0].Name{
   x,e:=control.RecordFingerprint(rev);if e!=nil{t.Fatal(e)}
   refuse:=func(digest string){t.Helper();n:=f.k.writes;o,e:=g.InspectPendingPartialReverse(ctx,f.ctl,p,digest);if e==nil||o.Plan!=nil||o.EvidenceComplete||o.Restored.Complete||f.k.writes!=n{t.Fatal(o,e)}}
   refuse("stale")
   f.k.priorRouteWrong6=true;refuse(x);f.k.priorRouteWrong6=false
   raw:=files.raw;files.raw=raw+"<0>Other>192.0.2.99>>WGC3";refuse(x);files.raw=raw
   pending("restored")
  }
  c:=chains[s.Name]
  switch s.Kind{
  case "restore_rule":
   if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V4,o.Plan.Ledger.IPv4,origin.Before.IPv4);e!=nil{t.Fatal(e)}
  case "attach_prior":if e=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)}
  case "detach_desired","release_guard":if e=d.Detach(ctx,c);e!=nil{t.Fatal(e)}
  case "remove_desired","remove_guard":
   if e=d.RemoveDetachedChecked(ctx,c,func()error{_,e:=observe();return e});e!=nil{t.Fatal(e)}
  case "prove_restored","prove_final":
   proof,e:=g.verifyPartialRemovalRoutes(ctx,*v.Plan,true,true)
   if e!=nil||!proof.Complete{t.Fatal(proof,e)}
  default:t.Fatal("unknown reverse operation",s)
  }
  after:=mustObserve()
  pending(boundary())
  again,e:=control.BindPartialReverseOperation(rev,after);if e!=nil||again.Step!=s||again.AlreadyApplied==proof{t.Fatal(again,e)}
  if s.Kind=="restore_rule"&&!reflect.DeepEqual(again.RuleBefore,again.RuleAfter){t.Fatal("already applied rule would be added twice")}
  rows[i].Status="complete"
  rev,e=control.AdvancePartialReverseReceipt(rev,s.Kind+"/"+s.Name,"complete");if e!=nil{t.Fatal(e)};rev=persist(rev)
  after=mustObserve()
  pending(boundary())
  if _,e=control.BindPartialReverseOperation(rev,after);e==nil{t.Fatal("binding without started receipt accepted")}
 }
 out:=mustObserve()
 if !reflect.DeepEqual(out.Plan.Ledger,origin.Before)||!reflect.DeepEqual(out.Plan.Observed,origin.Firewall.Before){t.Fatal(out)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||j.Phase!="partial_reverse_done"{t.Fatal(j,e)}else{got,e:=j.PartialReverseOrigin();if e!=nil||!reflect.DeepEqual(got,origin){t.Fatal("fixture modified durable origin",got,e)}}
 for _,c:=range origin.Firewall.Before{
  tab:=f.k.tables[c.Binary+"/"+c.Table]
  if strings.Join(tab.chains[tab.parent][0]," ")!="-j "+c.Name{t.Fatal("prior not first",c.Name)}
 }
 // A crash after the final receipt but before clearing the journal
 // requires a fresh restored proof, never additional kernel writes.
 x,e:=control.RecordFingerprint(rev);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 f.k.priorRouteWrong6=true
 if result,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||result.Complete||f.k.writes!=n{t.Fatal(result,e)}
 f.k.priorRouteWrong6=false
 obs,wire:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseResume)
 if wire.Pending.Lifecycle.PendingPhase!="partial_reverse_done"||wire.Pending.Reverse.ProofBoundary!="restored"||wire.Pending.Reverse.JournalFingerprint!=x{t.Fatal(wire)}
 finished,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseResume,obs.Evidence,obs.Fingerprint)
 if e!=nil||!finished.Complete||finished.Reverse==nil||!finished.Reverse.Restored||f.k.writes!=n{t.Fatal(finished,e)}
 assertPartialReverseDone(t,f,prior,*v.Plan)
}
