package cycle

import(
 "context"
 "encoding/json"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestPartialRemovalJournalCanonicalRoundTrip(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,overlay)
  n:=f.k.writes
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p)
  if e!=nil||v.Plan==nil||v.Record==nil||!v.Routes.Complete{t.Fatal(v,e)}
  r:=*v.Record
  if r.Phase!="partial_prepare"||r.PartialRemoval==nil||r.PartialRemoval.Mode!=v.Plan.Scope.Mode{t.Fatal(r)}
  q,e:=DecodePartialRemoval(r);if e!=nil||!reflect.DeepEqual(q,*v.Plan){t.Fatal(q,e)}
  if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
  q,e=DecodePartialRemoval(*j);if e!=nil||!reflect.DeepEqual(q,*v.Plan){t.Fatal(q,e)}
  x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
  if i,e:=g.InspectLifecycle(ctx,f.ctl,p);e!=nil||i.Proposal.Action!="blocked"||i.PendingDigest!=x||i.Proposal.ApplyEnabled{t.Fatal(i,e)}
  if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("legacy intent consumed partial",e)}
  if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary recovery consumed partial",e)}
  if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("retirement consumed partial",e)}
  if _,_,e=DecodeForward(*j);e==nil{t.Fatal("decoded as forward")}
  if _,_,e=DecodeExpandedRetirement(*j);e==nil{t.Fatal("decoded as retirement")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if k,e:=f.ctl.Journal.Load();e!=nil||k==nil||!reflect.DeepEqual(*k,*j){t.Fatal(k,e)}
 }
}
func TestPartialRemovalJournalTamperAndReceiptRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 for _,change:=range []func(*control.Record){
  func(r *control.Record){r.PartialRemoval=nil},
  func(r *control.Record){r.Phase="forward_prepare"},
  func(r *control.Record){r.PartialRemoval.Mode=RetirementForwardOnly},
  func(r *control.Record){r.Phase="partial_rollback"},
  func(r *control.Record){r.Phase="partial_guard"},
  func(r *control.Record){r.PartialRemoval.Swap=[]control.StageEvidence{{Name:r.Firewall.Before[0].Name,Status:"detached"}}},
  func(r *control.Record){r.PartialRemoval.Rules=[]control.StageEvidence{{Name:"-6/12102",Status:"deleted"}}},
  func(r *control.Record){r.Firewall.After.AffectedMACs=[]string{"02:00:00:00:00:11"}},
  func(r *control.Record){r.Transition.Desired[0].Destination="wgc5"},
  func(r *control.Record){r.After.IPv6=nil},
 }{
  r:=copyRetirementJournal(t,*v.Record);change(&r)
  if _,e=DecodePartialRemoval(r);e==nil{t.Fatal("tampered partial journal accepted",r)}
 }
 // Even correctly rehashed valid runtime state cannot alter retained
 // history or chain contents in the typed canonical pair.
 r:=copyRetirementJournal(t,*v.Record)
 b:=v.Plan.After;b.LastSampleUnix++
 r.PartialRemoval.After,e=json.Marshal(b);if e!=nil{t.Fatal(e)}
 r.Identity.AfterDigest,e=runtime.Digest(b);if e!=nil{t.Fatal(e)}
 if e=r.Validate();e!=nil{t.Fatal("test needs low-level valid digest",e)}
 if _,e=DecodePartialRemoval(r);e==nil{t.Fatal("rehash changed retained history accepted")}
 r=copyRetirementJournal(t,*v.Record)
 r.Firewall.After.Final[0].Rules=r.Firewall.After.Final[0].Rules[:1]
 if _,e=DecodePartialRemoval(r);e==nil{t.Fatal("noncanonical retained chain accepted")}
}
