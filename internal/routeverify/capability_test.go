package routeverify

import (
	"context"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

type capabilityRouteRunner struct {
	fake
	calls []string
}
func (r *capabilityRouteRunner) Run(ctx context.Context,cmd string,args ...string)(string,error){
	r.calls=append(r.calls,cmd+" "+strings.Join(args," "))
	return r.fake.Run(ctx,cmd,args...)
}
func capabilityRouteFixture(t *testing.T, mixed bool) routing.CapabilityProjection {
	t.Helper()
	in:=routing.CapabilityInput{WAN4:"ppp0",Devices:[]routing.CapabilityRequest{
		{Assignment:routing.Assignment{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wan"},Base:"wgc1",IPv6:routing.IPv6Contain},
	}}
	if mixed {
		in.Devices=append(in.Devices,routing.CapabilityRequest{Assignment:routing.Assignment{IP:"192.0.2.11",MAC:"02:00:00:00:00:11",Destination:"wgc2"},Base:"wgc2",IPv6:routing.IPv6Forward})
	}
	p,err:=routing.ProjectCapabilities(in)
	if err!=nil { t.Fatal(err) }
	return p
}
func TestCapabilityRoutesMixedScopeAndPrivacyAddresses(t *testing.T){
	p:=capabilityRouteFixture(t,true)
	f:=&capabilityRouteRunner{fake:fake{
		"ip -6 neigh show dev br0":"2001:db8:1::10 lladdr 02:00:00:00:00:10 STALE\n2001:db8:1::11 lladdr 02:00:00:00:00:11 STALE\n2001:db8:1::12 lladdr 02:00:00:00:00:11 REACHABLE",
		"ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0":"1.1.1.1 dev ppp0",
		"ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0":"1.1.1.1 dev wgc2 table wgc2",
		"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x20000":"2606:4700:4700::1111 dev wgc2 table wgc2",
		"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::12 iif br0 mark 0x20000":"2606:4700:4700::1111 dev wgc2 table wgc2",
	}}
	got,err:=VerifyCapabilities(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||!got.RouteChecksComplete||len(got.Devices)!=2||!got.Devices[0].ContainmentProofRequired||
		len(got.Devices[0].Device.IPv6)!=0||got.Devices[1].ContainmentProofRequired||len(got.Devices[1].Device.IPv6)!=2||len(f.calls)!=5 {
		t.Fatalf("%+v / %v calls %v",got,err,f.calls)
	}
	for _,call:=range f.calls { if strings.Contains(call,"from 2001:db8:1::10 ") { t.Fatal("contained source simulated") } }
	f.fake["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::12 iif br0 mark 0x20000"]="2606:4700:4700::1111 dev ppp0"
	got,err=VerifyCapabilities(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||got.RouteChecksComplete||got.Devices[1].Device.Complete { t.Fatalf("wrong egress accepted %+v / %v",got,err) }
	f.fake["ip -6 neigh show dev br0"]="2001:db8:1::10 lladdr 02:00:00:00:00:10 STALE"
	got,err=VerifyCapabilities(context.Background(),f,p,"br0","1.1.1.1","2606:4700:4700::1111")
	if err!=nil||got.RouteChecksComplete||got.Devices[1].Device.Issue=="" { t.Fatalf("missing neighbor accepted %+v / %v",got,err) }
}

func TestCapabilityRoutesContainedOnlyAndWrongIPv4(t *testing.T){
	p:=capabilityRouteFixture(t,false)
	f:=&capabilityRouteRunner{fake:fake{"ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0":"1.1.1.1 dev ppp0"}}
	got,err:=VerifyCapabilities(context.Background(),f,p,"br0","1.1.1.1","")
	if err!=nil||!got.RouteChecksComplete||len(f.calls)!=1||!got.Devices[0].ContainmentProofRequired { t.Fatalf("%+v / %v calls %v",got,err,f.calls) }
	f.fake["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev wgc1 table wgc1"
	got,err=VerifyCapabilities(context.Background(),f,p,"br0","1.1.1.1","")
	if err!=nil||got.RouteChecksComplete { t.Fatalf("wrong IPv4 accepted %+v / %v",got,err) }
}

func TestCapabilityRoutesRejectsInvalidInputsBeforeCommands(t *testing.T){
	p:=capabilityRouteFixture(t,true)
	empty,err:=routing.ProjectCapabilities(routing.CapabilityInput{})
	if err!=nil { t.Fatal(err) }
	for _,tc:=range []struct{p routing.CapabilityProjection;lan,v4,v6 string}{
		{p,"br1","1.1.1.1","2606:4700:4700::1111"},
		{p,"br0","192.168.1.1","2606:4700:4700::1111"},
		{p,"br0","1.1.1.1",""},
		{p,"br0","1.1.1.1","fe80::1"},
		{empty,"br0","1.1.1.1",""},
		{routing.CapabilityProjection{},"br0","1.1.1.1",""},
	} {
		f:=&capabilityRouteRunner{fake:fake{}}
		if _,err:=VerifyCapabilities(context.Background(),f,tc.p,tc.lan,tc.v4,tc.v6);err==nil||len(f.calls)!=0 { t.Fatalf("invalid accepted %+v %v",tc,f.calls) }
	}
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	f:=&capabilityRouteRunner{fake:fake{}}
	if _,err=VerifyCapabilities(ctx,f,p,"br0","1.1.1.1","2606:4700:4700::1111");err==nil||len(f.calls)!=0 { t.Fatal("canceled observation admitted") }
}
