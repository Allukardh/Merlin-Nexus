package cycle

import("context";"reflect";"testing")
func TestStableExecutionStateOnlyAndStructuralFailover(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 s:=intentSample(t,f,p,1300);i,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_cycle"{t.Fatal(i,e)}
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 n:=f.k.writes
 v,e:=g.ExecuteStable(ctx,f.ctl,p,s,i);if e!=nil||!v.Complete||v.Action!="state_only"||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
 saved,e:=f.store.Load(integrationBoot);if e!=nil||saved==nil||saved.LastSampleUnix!=s.Result.FinishedAt||!reflect.DeepEqual(saved.Kernel,prior.Kernel){t.Fatal("state-only result",e)}
 if _,e=g.ExecuteStable(ctx,f.ctl,p,s,i);e==nil||f.k.writes!=n{t.Fatal("stale observation accepted",e)}
 f.k.lost=true;s=intentSample(t,f,p,1600)
 i,e=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_cycle"{t.Fatal(i,e)}
 f.k.fail6=true
 if _,e=g.ExecuteStable(ctx,f.ctl,p,s,i);e==nil{t.Fatal("injected failure accepted")}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,saved){t.Fatal("rollback changed prior",e)}
 s=intentSample(t,f,p,1610);i,e=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 v,e=g.ExecuteStable(ctx,f.ctl,p,s,i);if e!=nil||!v.Complete||v.Action!="switch"{t.Fatal(v,e)}
 got,e=f.store.Load(integrationBoot);if e!=nil||got==nil||got.Kernel.Assignments[0].Destination!="wgc2"||files.raw!=firstHost{t.Fatal("failover result",e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("journal",e)}
}
