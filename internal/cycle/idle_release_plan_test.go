package cycle
import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
)
func TestLastHostIdleReleasePlanOnly(t *testing.T){
 ctx:=context.Background();f,files,_,p:=overlayIntentFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10")
 f.k.now=1600
 s:=discovery.Read(ctx,f.k,files,1600)
 n:=f.k.writes
 q,e:=PrepareIdleRelease(p,integrationBoot,*prior,s,prior.LAN,1600)
 if e!=nil||!q.After.Idle||q.ApplyEnabled||q.After.Kernel.Slot!=""||len(q.After.Kernel.Chains)!=0||len(q.After.Kernel.Ledger.IPv4)+len(q.After.Kernel.Ledger.IPv6)!=0||len(q.Temporary)!=2||!reflect.DeepEqual(q.AffectedMACs,[]string{"02:00:00:00:00:10"}){t.Fatalf("%+v %v",q,e)}
 if f.k.writes!=n{t.Fatal("planning mutated kernel")}
 got,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(got,prior){t.Fatal("planning mutated state",e)}
 s.Inventory.IntentStatus=inventory.IntentEmptyUnconfirmed
 if _,e=PrepareIdleRelease(p,integrationBoot,*prior,s,prior.LAN,1600);e==nil{t.Fatal("unconfirmed empty source accepted")}
}
func TestLastHostNativeOnlyReleasePlanRefuses(t *testing.T){
 ctx:=context.Background();f,files,_,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300
 s:=discovery.Read(ctx,f.k,files,1300)
 if _,e=PrepareIdleRelease(p,integrationBoot,*prior,s,prior.LAN,1300);e==nil{t.Fatal("native-only rollback accepted")}
}
