package cycle

import (
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

func TestLifecyclePartialOwnershipMatrix(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,_,p,prior:=partialProofFixture(t,overlay)
  s:=discovery.Read(ctx,f.k,files,1900)
  clean:=drift.Report{Classification:"intact"}
  check:=func(label,action string,profile config.AdaptiveProfile,cur discovery.Snapshot,d drift.Report){
   t.Helper();v:=ClassifyLifecycle(profile,integrationBoot,&prior,nil,cur,d,prior.LAN,1900)
   if v.Action!=action||v.ApplyEnabled||v.NeedsSample{t.Fatal(label,v)}
  }
  check("strict subset","plan_partial_removal",p,s,clean)
  changed:=func()discovery.Snapshot{v:=s;v.Inventory.Hosts=append([]inventory.Host(nil),s.Inventory.Hosts...);return v}
  b:=changed();b.Inventory.Hosts[0].Interface="wgc3";check("retained preference","blocked",p,b,clean)
  b=changed();b.Inventory.Hosts=append(b.Inventory.Hosts,inventory.Host{IPv4:"192.0.2.12",MAC:"02:00:00:00:00:12",Interface:"wgc3"});check("equal count replacement","blocked",p,b,clean)
  b=changed();b.Inventory.Hosts=append(b.Inventory.Hosts,inventory.Host{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:99",Interface:"wgc1"});check("rebound IP","blocked",p,b,clean)
  b=changed();b.Inventory.Hosts[0].MAC="02:00:00:00:00:10";check("moved MAC","blocked",p,b,clean)
  b=changed();b.Inventory.Hosts=append(b.Inventory.Hosts,b.Inventory.Hosts[0]);check("duplicate","blocked",p,b,clean)
  b=s;b.Rules4+="\n11210: from 192.0.2.10 lookup wgc1";check("removed native rule remains","blocked",p,b,clean)
  b=s;b.NeighborsRead=false;check("unverified identity","blocked",p,b,clean)
  b=s;b.ObservedAt=1800;check("stale","blocked",p,b,clean)
  check("drift","blocked",p,s,drift.Report{Classification:"missing_or_detached"})
  other,e:=config.Adaptive("stability");if e!=nil{t.Fatal(e)}
  if other.Name==p.Name{other,e=config.Adaptive("performance");if e!=nil{t.Fatal(e)}}
  check("profile change","blocked",other,s,clean)
 }
}

func TestGenericIntentDispatchCannotBypassPartialEntry(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Proposal.Action!="plan_partial_removal"||life.Proposal.NeedsSample{t.Fatal(life,e)}
  n:=f.k.writes;raw:=files.raw
  refuse:=func(i LifecycleInspection){
   t.Helper();v,e:=g.ExecuteIntent(ctx,f.ctl,p,health.Sample{},i)
   if e==nil||v.Complete||v.Mode!=""||f.k.writes!=n{t.Fatal(v,e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
   if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
  }
  refuse(life)
  forged:=life;forged.Proposal=lifecycle("plan_intent","forged",true);refuse(forged)
  // Route proof can fail without changing the specialist ownership.
  f.k.nativeReturnWrong6=true
  if v,e:=g.InspectPartialEntry(ctx,f.ctl,p,life);e==nil||v.EvidenceComplete||v.Removal!=nil||f.k.writes!=n{t.Fatal(v,e)}
  fresh,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||fresh.Proposal.Action!="plan_partial_removal"||fresh.Proposal.NeedsSample{t.Fatal(fresh,e)}
  refuse(fresh);refuse(forged)
  f.k.nativeReturnWrong6=false
  selected,e:=g.InspectPartialEntry(ctx,f.ctl,p,fresh);if e!=nil||!selected.EvidenceComplete{t.Fatal(selected,e)}
  out,e:=g.ExecutePartialEntryObserved(ctx,f.ctl,p,selected,ExecutePartialForwardStart)
  if e!=nil||!out.Complete||files.raw!=raw{t.Fatal(out,e)}
  assertPartialDone(t,f,*selected.Removal.Plan)
 }
}

func TestDirectIntentEntriesRefuseNewPartialRemoval(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  s:=intentSample(t,f,p,1900)
  cur:=discovery.Read(ctx,f.k,files,1900)
  plan,e:=PrepareIntent(p,integrationBoot,prior,s,cur,prior.LAN,1900)
  if e!=nil||plan.After==nil{t.Fatal(plan,e)}
  // The pure historical planner remains able to describe removals,
  // but its result no longer grants access to the ordinary writer.
  o:=&intentObserver{g:g,p:p,sample:s,plan:plan}
  n:=f.k.writes;raw:=files.raw
  if e=o.ValidateIntentTransition(o.transition());e==nil{t.Fatal("legacy observer admitted removal")}
  if _,e=o.RecoveryIdentity(ctx);e==nil{t.Fatal("legacy observer issued new identity")}
  if e=o.Preflight(ctx,o.transition());e==nil{t.Fatal("legacy observer admitted staging")}
  // Omitting or relabeling the change cannot hide missing membership.
  forged:=*o;forged.plan.Changes=[]IntentChange{{Kind:"added",IP:"192.0.2.11"}}
  if e=forged.ValidateIntentTransition(forged.transition());e==nil{t.Fatal("forged change admitted removal")}
  out,e:=g.Execute(ctx,f.ctl,p,s)
  if e==nil||out.Committed||out.RolledBack||out.RecoveryRequired{t.Fatal(out,e)}
  if _,e=g.MetadataGate.Commit(ctx,f.ctl,p,s);e==nil{t.Fatal("metadata accepted removal")}
  if v,e:=g.ExecuteForward(ctx,f.ctl,p,s,false);e==nil||v.Complete||v.Committed{t.Fatal(v,e)}
  if f.k.writes!=n||files.raw!=raw{t.Fatal("generic writer mutated state")}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_partial_removal"{t.Fatal(i,e)}
  selected,e:=g.InspectPartialEntry(ctx,f.ctl,p,i);if e!=nil||!selected.EvidenceComplete{t.Fatal(selected,e)}
  v,e:=g.ExecutePartialEntryObserved(ctx,f.ctl,p,selected,ExecutePartialForwardStart)
  if e!=nil||!v.Complete||!v.Committed{t.Fatal(v,e)}
  assertPartialDone(t,f,*selected.Removal.Plan)
 }
}
