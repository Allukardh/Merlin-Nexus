package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)
func TestIdleCleanCommitAndRefusal(t *testing.T){
 ctx:=context.Background();f:=newRecoveryFixture(t)
 files:=&changingFiles{raw:"<0>Online>192.0.2.10>>WGC1"}
 f.gate.Files=files;f.k.now=1000
 p,_:=config.Adaptive("balanced")
 g:=MetadataGate{Runner:f.k,Files:files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock}
 n:=f.k.writes
 files.raw=""
 if _,e:=g.EnterIdle(ctx,f.ctl,p);e==nil||f.k.writes!=n{t.Fatalf("empty file accepted %v",e)}
 files.raw="<0>Online>192.0.2.10>>WGC1"
 f.k.tables["iptables/filter"].chains["NX4FA"]=nil
 if _,e:=g.EnterIdle(ctx,f.ctl,p);e==nil||f.k.writes!=n{t.Fatalf("foreign chain accepted %v",e)}
 delete(f.k.tables["iptables/filter"].chains,"NX4FA")
 v,e:=g.EnterIdle(ctx,f.ctl,p);if e!=nil||v.Action!="idle_committed"||v.State==nil||!v.State.Idle||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,v.State){t.Fatalf("state %+v %v",st,e)}
 v,e=g.EnterIdle(ctx,f.ctl,p);if e!=nil||v.Action!="idle_unchanged"||!reflect.DeepEqual(st,v.State)||f.k.writes!=n{t.Fatalf("repeat %+v %v",v,e)}
 rep:=doctor.Read(ctx,f.k,files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:f.gate.Hooks},1000)
 if rep.State!="idle"||rep.Discovery.Inventory.IntentStatus!=inventory.IntentZero||rep.Forwarding!=nil||!rep.ChecksPassed||f.k.writes!=n{t.Fatalf("doctor %+v",rep)}
 files.raw=firstHost
 if _,e=g.EnterIdle(ctx,f.ctl,p);e==nil||f.k.writes!=n{t.Fatalf("active selection accepted %v",e)}
 saved,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(saved,st){t.Fatal("idle record changed",e)}
}
func TestIdleDoesNotReleaseEstablishedPolicy(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10")
 n:=f.k.writes
 if _,e=g.MetadataGate.EnterIdle(ctx,f.ctl,p);e==nil||f.k.writes!=n{t.Fatalf("existing policy released %v",e)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,st){t.Fatal("established policy changed",e)}
}
