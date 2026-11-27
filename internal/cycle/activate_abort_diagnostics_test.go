package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

func TestDoctorInitialAbortReceiptsAreDiagnosticOnly(t *testing.T){
 ctx:=context.Background()
 f,_,g,p,prior,_:=initialAbortFixture(t,true,"activate_verify")
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.AbortInitialObserved(ctx,f.ctl,p,i,false)}()
 j,x:=expandedPending(t,f,"activate_abort_detach")
 paths:=doctor.Paths{State:g.Store.Path,Journal:f.ctl.Journal.Path,Hooks:g.Hooks}
 n:=f.k.writes
 v:=doctor.Read(ctx,f.k,g.Files,paths,f.k.now)
 if v.ApplyEnabled||v.ChecksPassed||v.Journal!=j.Phase||v.JournalFingerprint!=x||v.InitialAbortShape!="verified_structure_only"||!reflect.DeepEqual(v.InitialAbort,j.InitialAbort)||f.k.writes!=n{t.Fatal(v)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 v=doctor.Read(ctx,f.k,g.Files,paths,f.k.now)
 if v.ApplyEnabled||v.ChecksPassed||v.InitialAbortShape!="unverified"||v.InitialAbort==nil||f.k.writes!=n{t.Fatal(v)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
 if k,e:=f.ctl.Journal.Load();e!=nil||k==nil||!reflect.DeepEqual(*k,j){t.Fatal(k,e)}
}
func TestInitialAbortLifecycleFailsClosedOnScopeAndPhase(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior,r:=initialAbortFixture(t,true,"activate_verify")
 s:=discovery.Read(ctx,f.k,files,f.k.now)
 _,b,e:=DecodeActivation(r);if e!=nil{t.Fatal(e)}
 classify:=func(r control.Record)string{return ClassifyLifecycle(p,integrationBoot,prior,&r,s,drift.Report{Classification:"conflict_or_unknown"},b.LAN,f.k.now).Action}
 if classify(r)!="recover_initial_abort_start"{t.Fatal("expected dedicated start")}
 for _,phase:=range []string{"activate_prepare","activate_guard","activate_persist","activate_release","activate_cleanup","activate_cancel"}{
  bad:=r;bad.Phase=phase
  if classify(bad)!="blocked"{t.Fatal("ineligible phase",phase)}
 }
 x,e:=control.RecordFingerprint(r);if e!=nil{t.Fatal(e)}
 q,e:=g.InspectInitialAbort(ctx,f.ctl,p,x);if e!=nil||q.Record==nil{t.Fatal(q,e)}
 if classify(*q.Record)!="recover_initial_abort"{t.Fatal("expected pending specialist")}
 n:=f.k.writes
 files.raw="";i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatal(i,e)}
 files.raw=expandedZero
 f.k.nativeBase["192.0.2.11"]="wgc2"
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatal(i,e)}
 delete(f.k.nativeBase,"192.0.2.11")
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,r.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatal(i,e)}
}
