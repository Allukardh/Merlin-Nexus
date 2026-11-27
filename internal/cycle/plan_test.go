package cycle
import(
 "strings"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
)
func sample(now int64)(health.Sample,discovery.Snapshot){
 path:=func(n string)discovery.Routes{return discovery.Routes{Interface:n,ReadOK:true,Coverage:true,Raw:"default dev "+n}}
 wan,a,b:=path("ppp0"),path("wgc1"),path("wgc2")
 orig:=discovery.Snapshot{ObservedAt:now-20,ObservationComplete:true,IntentFingerprint:strings.Repeat("a",64),WAN4:wan,WAN6:wan,
  Inventory:inventory.Sources{Hosts:[]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:"wgc1"}}},
  Tunnels:[]discovery.Tunnel{{Name:"wgc1",IPv4:a,IPv6:a,HandshakeUnix:now-30,HandshakeRead:true},{Name:"wgc2",IPv4:b,IPv6:b,HandshakeUnix:now-30,HandshakeRead:true}}}
 current:=orig;current.ObservedAt=now;current.NeighborsRead=true;current.Neighbors=[]routeverify.Neighbor{{Address:"2001:db8::10",MAC:"02:00:00:00:00:10",State:"STALE"}}
 m:=func(n string,avg float64)routing.Measurement{f:=routing.Family{Health:decision.Up,AvgMS:avg};h:=int64(30);return routing.Measurement{Name:n,IPv4:f,IPv6:f,HandshakeAgeSec:&h}}
 return health.Sample{Snapshot:orig,Result:health.Result{StartedAt:now-19,FinishedAt:now-1,IntentFingerprint:orig.IntentFingerprint,Measurements:[]routing.Measurement{m("wan",200),m("wgc1",100),m("wgc2",20)}}},current
}
func TestBootstrapThenStateOnlyThenSwitch(t *testing.T){
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 boot:="12345678-1234-1234-1234-123456789abc"
 lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}
 s,c:=sample(1000)
 a,e:=Prepare(p,boot,nil,s,c,lan,1000);if e!=nil||a.Action!="bootstrap"||a.After==nil{t.Fatalf("%+v %v",a,e)}
 if a.After.Kernel.Assignments[0].Destination!="wgc1"{t.Fatal("bootstrap did not preserve Director base")}
 if _,e=a.Request();e!=nil{t.Fatal(e)}
 s,c=sample(1300)
 b,e:=Prepare(p,boot,a.After,s,c,lan,1300);if e!=nil||b.Action!="state_only"||b.After==nil{t.Fatalf("%+v %v",b,e)}
 if b.After.Kernel.Slot!=a.After.Kernel.Slot||b.After.Decisions["192.0.2.10"].PendingRuns!=1{t.Fatal("state-only did not retain slot and advance counter")}
 if _,e=b.Request();e==nil{t.Fatal("state-only generated mutation request")}
 if _,e=Prepare(p,boot,b.After,s,c,lan,1300);e==nil{t.Fatal("replayed sample counted")}
 s,c=sample(1600)
 d,e:=Prepare(p,boot,b.After,s,c,lan,1600);if e!=nil||d.Action!="switch"||d.After==nil||d.After.Kernel.Assignments[0].Destination!="wgc2"{t.Fatalf("%+v %v",d,e)}
}
func TestUnknownBlocksAndIntentChangeRequiresReconcile(t *testing.T){
 p,_:=config.Adaptive("balanced");boot:="12345678-1234-1234-1234-123456789abc"
 lan:=firewall.LAN{Interface:"br0"}
 s,c:=sample(1000)
 s.Result.Measurements[1].IPv6.Health=decision.Unknown
 out,e:=Prepare(p,boot,nil,s,c,lan,1000);if e!=nil||out.Action!="hold_unverified"||out.After!=nil{t.Fatalf("%+v %v",out,e)}
}
