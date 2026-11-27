package cycle
import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
)
func TestIntentDispatchMetadataAndStaleEvidence(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw="<1>Renamed>192.0.2.10>>WGC1"
 s:=intentSample(t,f,p,1300)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_intent"{t.Fatal(i,e)}
 n:=f.k.writes
 bad:=i;bad.CommittedDigest="stale"
 if _,e=g.ExecuteIntent(ctx,f.ctl,p,s,bad);e==nil||f.k.writes!=n{t.Fatal("stale evidence accepted",e)}
 out,e:=g.ExecuteIntent(ctx,f.ctl,p,s,i)
 if e!=nil||!out.Complete||out.Mode!="metadata"||f.k.writes!=n{t.Fatal(out,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil||got.IntentFingerprint!=i.IntentFingerprint||!reflect.DeepEqual(got.Kernel,prior.Kernel){t.Fatal("metadata changed policy",e)}
}
func TestIntentDispatchRollbackFailureNeverFallsThrough(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_intent"{t.Fatal(i,e)}
 f.k.fail6=true
 out,e:=g.ExecuteIntent(ctx,f.ctl,p,s,i)
 if e==nil||out.Complete||out.Mode!="rollback_capable"{t.Fatal(out,e)}
 assertRepairExact(t,f,*prior)
 s=intentSample(t,f,p,1310);i,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 out,e=g.ExecuteIntent(ctx,f.ctl,p,s,i)
 if e!=nil||!out.Complete||out.Mode!="rollback_capable"{t.Fatal(out,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil||len(got.Kernel.Assignments)!=2||got.IntentFingerprint!=i.IntentFingerprint{t.Fatal(got,e)}
}
func TestIntentDispatchForwardFailurePreservesImmutableTarget(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=forwardFixture(t)
 s:=intentSample(t,f,p,1300)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_intent"{t.Fatal(i,e)}
 f.k.fail6=true
 out,e:=g.ExecuteIntent(ctx,f.ctl,p,s,i)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||out.Mode!="forward_only"||!f.k.guarded(){t.Fatal(out,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="forward_rules"{t.Fatal(j,e)}
 a,b,e:=DecodeForward(*j);if e!=nil||!reflect.DeepEqual(a,prior){t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.ExecuteIntent(ctx,f.ctl,p,s,i);e==nil||f.k.writes!=n{t.Fatal("pending forward ignored",e)}
 v,e:=g.ExecuteForward(ctx,f.ctl,p,s,true);if e!=nil||!v.Complete||!v.Committed{t.Fatal(v,e)}
 assertForwardCommit(t,f,b)
 if files.raw!="<1>Online>192.0.2.10>>WGC2"{t.Fatal("native edit changed")}
}
func TestIntentDispatchMixedUnsupportedScopeNoWrites(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=forwardFixture(t)
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300);i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_intent"{t.Fatal(i,e)}
 n:=f.k.writes
 out,e:=g.ExecuteIntent(ctx,f.ctl,p,s,i)
 if e==nil||out.Complete||out.Mode!=""||f.k.writes!=n{t.Fatal(out,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
}
