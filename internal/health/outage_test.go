package health
import(
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
func TestStructuralAbsenceRequiresTwoSuccessfulInventories(t *testing.T){
 p,_:=config.Adaptive("balanced")
 w:=discovery.Routes{Interface:"ppp0",ReadOK:true,Coverage:true,Raw:"default dev ppp0"}
 a:=discovery.Snapshot{ObservedAt:100,ObservationComplete:true,WireGuardInventoryRead:true,LinkInventoryRead:true,Links:[]string{"lo","br0"},IntentFingerprint:"fixture",WAN4:w,WAN6:w}
 b:=a;b.ObservedAt=130
 f:=routing.Family{Health:decision.Up,AvgMS:20}
 s:=Sample{Snapshot:a,Result:Result{StartedAt:101,FinishedAt:120,IntentFingerprint:"fixture",Measurements:[]routing.Measurement{{Name:"wan",IPv4:f,IPv6:f}}}}
 rank,e:=FreshRanking(p,s,b,130,0,300,[]string{"wan"});if e!=nil{t.Fatal(e)}
 if len(rank)!=6{t.Fatalf("%+v",rank)}
 for _,v:=range rank{if v.Name!="wan"&&v.Health!=decision.Down{t.Fatal(v)}}
 b.WireGuardInventoryRead=false
 rank,e=FreshRanking(p,s,b,130,0,300,nil);if e!=nil||len(rank)!=1{t.Fatalf("%+v %v",rank,e)}
 b=a;b.ObservedAt=130;b.Links=[]string{"lo","br0","wgc1"}
 if StructuralDown(a,b,"wgc1"){t.Fatal("kernel link still present")}
 b=a;b.ObservedAt=130;b.LinkInventoryRead=false
 if StructuralDown(a,b,"wgc1"){t.Fatal("unavailable independent link inventory accepted")}
 b=a;b.ObservedAt=130;b.Tunnels=[]discovery.Tunnel{{Name:"wgc1"}}
 if StructuralDown(a,b,"wgc1"){t.Fatal("single absence accepted")}
}
