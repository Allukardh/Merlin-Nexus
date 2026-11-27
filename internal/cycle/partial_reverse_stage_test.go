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
// the started receipt; this is not a reverse executor or durable journal.
func TestPartialReverseStageAllBoundaries(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=partialProofFixture(t,true)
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
 for i,s:=range plan.Steps{
  rows=append(rows,control.StageEvidence{Name:s.Kind+"/"+s.Name,Status:"started"})
  o:=mustObserve()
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
  mustObserve()
  rows[i].Status="complete"
  mustObserve()
 }
 out:=mustObserve()
 if !reflect.DeepEqual(out.Plan.Ledger,origin.Before)||!reflect.DeepEqual(out.Plan.Observed,origin.Firewall.Before){t.Fatal(out)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal("fixture modified durable origin",j,e)}
 for _,c:=range origin.Firewall.Before{
  tab:=f.k.tables[c.Binary+"/"+c.Table]
  if strings.Join(tab.chains[tab.parent][0]," ")!="-j "+c.Name{t.Fatal("prior not first",c.Name)}
 }
}
