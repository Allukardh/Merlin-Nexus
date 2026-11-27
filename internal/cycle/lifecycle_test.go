package cycle
import(
 "context"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)
func TestLifecycleRoutingAndPendingPrecedence(t *testing.T){
 ctx:=context.Background();f,files,g,p,idle:=activationFixture(t)
 s:=intentSample(t,f,p,1900)
 cur:=discovery.Read(ctx,f.k,files,1900)
 clean:=drift.Report{Classification:"intact"}
 q:=ClassifyLifecycle(p,integrationBoot,&idle,nil,cur,clean,idle.LAN,1900)
 if q.Action!="plan_activation"||!q.NeedsSample||q.ApplyEnabled{t.Fatalf("%+v",q)}
 r,e:=g.InspectActivation(ctx,p,s);if e!=nil{t.Fatal(e)}
 q=ClassifyLifecycle(p,integrationBoot,&idle,&r,cur,drift.Report{Classification:"conflict_or_unknown"},idle.LAN,1900)
 if q.Action!="recover_activation"||!q.NeedsSample||q.ApplyEnabled{t.Fatalf("%+v",q)}
 stale:=cur;stale.ObservedAt=1800
 q=ClassifyLifecycle(p,integrationBoot,&idle,&r,stale,clean,idle.LAN,1900)
 if q.Action!="blocked"{t.Fatal(q)}
 q=ClassifyLifecycle(p,integrationBoot,&idle,nil,cur,drift.Report{Classification:"conflict_or_unknown"},idle.LAN,1900)
 if q.Action!="blocked"{t.Fatal(q)}
 q=ClassifyLifecycle(p,integrationBoot,nil,nil,cur,clean,idle.LAN,1900)
 if q.Action!="plan_bootstrap"||!q.NeedsSample{t.Fatal(q)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.11")
 zero:=discovery.Read(ctx,f.k,files,1900)
 if zero.Inventory.IntentStatus!=inventory.IntentZero{t.Fatal(zero.Inventory.IntentStatus)}
 q=ClassifyLifecycle(p,integrationBoot,&idle,nil,zero,clean,idle.LAN,1900)
 if q.Action!="enter_idle"||q.NeedsSample{t.Fatal(q)}
 q=ClassifyLifecycle(p,integrationBoot,nil,nil,zero,clean,idle.LAN,1900)
 if q.Action!="enter_idle"||q.NeedsSample{t.Fatal(q)}
 files.raw=""
 bad:=discovery.Read(ctx,f.k,files,1900)
 q=ClassifyLifecycle(p,integrationBoot,&idle,nil,bad,clean,idle.LAN,1900)
 if q.Action!="blocked"{t.Fatal(q)}
}
func TestLifecycleActiveRepairBeforeRanking(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)}
 f.k.now=1300;cur:=discovery.Read(ctx,f.k,files,1300)
 clean:=drift.Report{Classification:"intact"};missing:=drift.Report{Classification:"missing_or_detached"}
 q:=ClassifyLifecycle(p,integrationBoot,st,nil,cur,clean,st.LAN,1300)
 if q.Action!="plan_cycle"||!q.NeedsSample{t.Fatal(q)}
 q=ClassifyLifecycle(p,integrationBoot,st,nil,cur,missing,st.LAN,1300)
 if q.Action!="repair"||q.NeedsSample{t.Fatal(q)}
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 cur=discovery.Read(ctx,f.k,files,1300)
 q=ClassifyLifecycle(p,integrationBoot,st,nil,cur,missing,st.LAN,1300)
 if q.Action!="blocked"{t.Fatal(q)}
 q=ClassifyLifecycle(p,integrationBoot,st,nil,cur,clean,st.LAN,1300)
 if q.Action!="plan_intent"||!q.NeedsSample{t.Fatal(q)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10")
 cur=discovery.Read(ctx,f.k,files,1300)
 q=ClassifyLifecycle(p,integrationBoot,st,nil,cur,clean,st.LAN,1300)
 if q.Action!="plan_expanded_retirement"||q.NeedsSample||q.ApplyEnabled{t.Fatal("native-only retirement not routed",q)}
 _=g
 f,files,_,p,prior:=retireFixture(t)
 cur=discovery.Read(ctx,f.k,files,1600)
 q=ClassifyLifecycle(p,integrationBoot,&prior,nil,cur,clean,prior.LAN,1600)
 if q.Action!="plan_retirement"||q.NeedsSample{t.Fatal(q)}
}
