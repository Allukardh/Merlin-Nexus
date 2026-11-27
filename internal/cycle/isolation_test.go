package cycle
import(
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
)
func two(now int64)(health.Sample,discovery.Snapshot){
 s,c:=sample(now)
 h:=inventory.Host{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"}
 s.Snapshot.Inventory.Hosts=append(s.Snapshot.Inventory.Hosts,h)
 c.Inventory.Hosts=append(c.Inventory.Hosts,h)
 return s,c
}
func TestUnobservedClientDoesNotBlockOtherSwitch(t *testing.T){
 p,_:=config.Adaptive("balanced");boot:="12345678-1234-1234-1234-123456789abc"
 lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}
 s,c:=two(1000);first,e:=Prepare(p,boot,nil,s,c,lan,1000);if e!=nil||first.After==nil{t.Fatalf("%+v %v",first,e)}
 s,c=two(1300);second,e:=Prepare(p,boot,first.After,s,c,lan,1300);if e!=nil||second.After==nil{t.Fatalf("%+v %v",second,e)}
 s,c=two(1600);third,e:=Prepare(p,boot,second.After,s,c,lan,1600);if e!=nil||third.Action!="switch"||third.After==nil{t.Fatalf("%+v %v",third,e)}
 if third.After.Kernel.Assignments[0].Destination!="wgc2"||third.After.Kernel.Assignments[1].Destination!="wgc1"||third.Decisions.Devices[1].Decision.Verified{t.Fatalf("%+v",third)}
 fp,e:=firewall.Build(third.Before.Projection,third.After.Projection,lan,third.After.Kernel.Slot)
 if e!=nil||len(fp.AffectedMACs)!=1||fp.AffectedMACs[0]!="02:00:00:00:00:10"{t.Fatalf("%+v %v",fp,e)}
}
