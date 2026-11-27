package cycle
import(
 "context"
 "errors"
 "os"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)
func TestLifecycleInspectionActiveRepairAndForeignRefusal(t *testing.T){
 ctx:=context.Background();f,_,_:=repairFixture(t);f.k.now=1300
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 gate:=MetadataGate{Runner:f.k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock}
 n:=f.k.writes
 v,e:=gate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||v.Proposal.Action!="plan_cycle"||v.CommittedDigest==""||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
 rebuildFixture(f);n=f.k.writes
 v,e=gate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||v.Proposal.Action!="repair"||v.Proposal.NeedsSample||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
 f.k.tables["iptables/filter"].chains["NX4FB"]=nil
 v,e=gate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||v.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
}
func TestLifecycleInspectionPendingAndInvalidJournal(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=activationFixture(t)
 s:=intentSample(t,f,p,1900);f.k.fail6=true
 if _,e:=g.Activate(ctx,f.ctl,p,s,false);e==nil{t.Fatal("expected failure")}
 n:=f.k.writes
 v,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||v.Proposal.Action!="recover_activation"||v.PendingPhase!="activate_rules"||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 if _,e=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);!errors.Is(e,runlock.ErrBusy){t.Fatal("busy inspection",e)}
 if e=lock.Release();e!=nil{t.Fatal(e)}
 if e=os.WriteFile(f.ctl.Journal.Path,[]byte("bad"),0600);e!=nil{t.Fatal(e)}
 if _,e=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);e==nil||f.k.writes!=n{t.Fatal("invalid journal treated as absent",e)}
}

func TestLifecycleLightCheckVerifiesRouteWithoutMutation(t *testing.T){
 ctx:=context.Background();f,_,g,p:=intentExecutionFixture(t);f.k.now=1300
 i,e:=g.MetadataGate.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_cycle"{t.Fatal(i,e)}
 n:=f.k.writes
 if e=g.CheckActive(ctx,f.ctl,p,i);e!=nil||f.k.writes!=n{t.Fatal("light check",e)}
 bad:=i;bad.CommittedDigest="wrong"
 if e=g.CheckActive(ctx,f.ctl,p,bad);e==nil||f.k.writes!=n{t.Fatal("wrong digest accepted",e)}
 f.k.priorRouteWrong6=true
 if e=g.CheckActive(ctx,f.ctl,p,i);e==nil||f.k.writes!=n{t.Fatal("wrong route accepted",e)}
}
