package cycle

import(
 "context"
 "reflect"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
)
func TestMetadataProfileCommitDoesNotTouchKernel(t *testing.T){
 ctx:=context.Background()
 f,_,prior:=repairFixture(t)
 p,_:=config.Adaptive("stability")
 f.k.now=1300
 old:=discovery.Read(ctx,f.k,f.gate.Files,1280)
 m,e:=health.Measure(ctx,f.k,p,old,func()time.Time{return time.Unix(1290,0)});if e!=nil{t.Fatal(e)}
 s:=health.Sample{Snapshot:old,Result:m}
 g:=MetadataGate{Runner:f.k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock}
 n:=f.k.writes
 // A foreign chain blocks even a metadata-only write.
 f.k.tables["iptables/filter"].chains["NX4FB"]=nil
 if _,e=g.Commit(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("foreign chain accepted: %v",e)}
 delete(f.k.tables["iptables/filter"].chains,"NX4FB")
 q,e:=g.Commit(ctx,f.ctl,p,s)
 if e!=nil||q.Action!="metadata_committed"||f.k.writes!=n{t.Fatalf("%+v %v",q,e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil{t.Fatalf("%+v %v",got,e)}
 fp,_:=p.Fingerprint()
 if got.Profile!=p.Name||got.ProfileFingerprint!=fp||!reflect.DeepEqual(got.Kernel,prior.Kernel)||!reflect.DeepEqual(got.Projection,prior.Projection){t.Fatalf("%+v",got)}
 if _,e=g.Commit(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("repeat accepted %v",e)}
}
