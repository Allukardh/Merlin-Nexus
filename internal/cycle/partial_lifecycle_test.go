package cycle

import (
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPartialLifecycleDiagnosticRefusesDriftAndInvalidCommittedSide(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,x:=expandedPending(t,f,"partial_rules")
 read:=func(profile config.AdaptiveProfile) LifecycleInspection{
  t.Helper();n:=f.k.writes
  v,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,profile)
  if e!=nil||v.Proposal.Action!="blocked"||v.Proposal.ApplyEnabled||v.Proposal.NeedsSample||f.k.writes!=n{t.Fatal(v,e)}
  return v
 }
 want:=read(p)
 if want.Partial==nil||!want.Partial.StructuralComplete||want.PendingDigest!=x||!reflect.DeepEqual(want.Partial.Inspections,[]string{"inspect_forward","inspect_reverse_start"}){t.Fatal(want)}
 refuse:=func(){t.Helper();if v:=read(p);v.Partial!=nil{t.Fatal("invalid partial diagnostic",v)}}
 raw:=files.raw;files.raw=raw+"<0>Other>192.0.2.99>>WGC3";refuse();files.raw=raw
 if e=f.store.Save(a.Plan.After,integrationBoot);e!=nil{t.Fatal(e)}
 refuse()
 if e=f.store.Save(prior,integrationBoot);e!=nil{t.Fatal(e)}
 d:=firewall.Driver{Runner:f.k}
 guard:=origin.Firewall.After.Temporary[0];desired:=origin.Firewall.After.Final[0]
 if e=d.Detach(ctx,guard);e!=nil{t.Fatal(e)}
 refuse()
 // Fixture-only restoration of exact desired-first/guard-second order.
 if e=d.AttachFirst(ctx,guard);e!=nil{t.Fatal(e)}
 if e=d.Detach(ctx,desired);e!=nil{t.Fatal(e)}
 if e=d.AttachFirst(ctx,desired);e!=nil{t.Fatal(e)}
 if v:=read(p);!reflect.DeepEqual(v.Partial,want.Partial){t.Fatal(v)}
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if v,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);e==nil||v.Partial!=nil||f.k.writes!=n{t.Fatal(v,e)}
 if e=lock.Release();e!=nil{t.Fatal(e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
}
