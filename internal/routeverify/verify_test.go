package routeverify

import(
	"context"
	"fmt"
	"strings"
	"testing"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)
type fake map[string]string
func(f fake)Run(_ context.Context,cmd string,args ...string)(string,error){
	if v,ok:=f[cmd+" "+strings.Join(args," ")];ok{return v,nil}
	return "",fmt.Errorf("unexpected command %s %v",cmd,args)
}
func TestForwardedRouteChecksBothPrivacyAddresses(t *testing.T){
	targets,err:=ipv6.BuildEffectiveTargets([]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:"wgc2"}},"")
	if err!=nil{t.Fatal(err)}
	p:=routing.KernelProjection{IPv4ExpectedEgress:map[string]string{"192.0.2.10":"wgc2"},IPv6Targets:targets}
	f:=fake{
		"ip -6 neigh show dev br0":"2001:db8:1::10 dev br0 lladdr 02:00:00:00:00:10 STALE\n2001:db8:1::11 lladdr 02:00:00:00:00:10 REACHABLE\nfe80::10 lladdr 02:00:00:00:00:10 STALE",
		"ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0":"1.1.1.1 from 192.0.2.10 dev wgc2 table wgc2",
		"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::10 iif br0 mark 0x20000":"2606:4700:4700::1111 from 2001:db8:1::10 dev wgc2 table wgc2",
		"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x20000":"2606:4700:4700::1111 from 2001:db8:1::11 dev wgc2 table wgc2",
	}
	out,err:=Verify(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||!out.Complete||out.ApplyEnabled||len(out.Devices[0].IPv6)!=2{t.Fatalf("%+v %v",out,err)}
	f["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x20000"]="2606:4700:4700::1111 dev ppp0"
	out,err=Verify(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||out.Complete{t.Fatalf("mismatch accepted %+v %v",out,err)}
	f["ip -6 neigh show dev br0"]="2001:db8:1::10 FAILED"
	out,err=Verify(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||out.Complete||out.Devices[0].Issue==""{t.Fatalf("unknown neighbor accepted %+v %v",out,err)}
}
func TestNeighborConflictRefused(t *testing.T){
	_,err:=Neighbors("2001:db8::1 lladdr 02:00:00:00:00:01 STALE\n2001:db8::1 lladdr 02:00:00:00:00:02 REACHABLE","br0")
	if err==nil{t.Fatal("ambiguous identity accepted")}
}
