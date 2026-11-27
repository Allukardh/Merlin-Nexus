package cycle

import (
 "context"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPartialEntryExplicitBothModes(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Proposal.Action!="plan_intent"{t.Fatal(life,e)}
  r:=&retirementProofRunner{k:f.k};g.Runner=r
  n:=f.k.writes;raw:=files.raw
  selected,e:=g.InspectPartialEntry(ctx,f.ctl,p,life)
  if e!=nil||!selected.EvidenceComplete||selected.ApplyEnabled||selected.Removal==nil||selected.Removal.Plan==nil||!selected.Removal.Routes.Complete||!reflect.DeepEqual(selected.Lifecycle,&life)||f.k.writes!=n{t.Fatal(selected,e)}
  refuse:=func(v PartialEntryInspection,choice PartialEntryChoice){
   t.Helper();out,e:=g.ExecutePartialEntryObserved(ctx,f.ctl,p,v,choice)
   if e==nil||out.Complete||out.Committed||f.k.writes!=n{t.Fatal(out,e)}
   if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  }
  refuse(selected,"")
  bad:=selected;bad.EvidenceComplete=false;refuse(bad,ExecutePartialForwardStart)
  bad=selected;v:=*selected.Removal;v.Routes.Retained.Complete=false;bad.Removal=&v;refuse(bad,ExecutePartialForwardStart)
  bad=selected;i:=*selected.Lifecycle;i.CommittedDigest="stale";bad.Lifecycle=&i;refuse(bad,ExecutePartialForwardStart)
  l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
  refuse(selected,ExecutePartialForwardStart);if e=l.Release();e!=nil{t.Fatal(e)}
  f.k.now=1899;refuse(selected,ExecutePartialForwardStart)
  f.k.now=1900
  files.raw=raw+"<0>Other>192.0.2.99>>WGC3";refuse(selected,ExecutePartialForwardStart);files.raw=raw
  // The only allowed difference in a fresh proposal is its clock.
  f.k.now+=10
  out,e:=g.ExecutePartialEntryObserved(ctx,f.ctl,p,selected,ExecutePartialForwardStart)
  if e!=nil||!out.Complete||!out.Committed||files.raw!=raw{t.Fatal(out,e)}
  assertPartialDone(t,f,*selected.Removal.Plan)
  for _,call:=range r.calls{if strings.HasPrefix(call,"ping"){t.Fatal("unexpected quality probe",call)}}
 }
}
