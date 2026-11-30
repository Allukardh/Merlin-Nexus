package routing

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func TestCapabilityProjectionPartitionsAllIdentities(t *testing.T) {
	in := CapabilityInput{WAN4:"ppp0", WAN6:"ppp0", Devices:[]CapabilityRequest{
		capabilityDevice("192.0.2.12","02:00:00:00:00:12","wgc1","wan",IPv6Contain),
		capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wgc1",IPv6Forward),
		capabilityDevice("192.0.2.11","02:00:00:00:00:11","wgc2","wan",IPv6Forward),
	}}
	p, err := ProjectCapabilities(in)
	if err != nil { t.Fatal(err) }
	c, err := p.Components()
	if err != nil || len(c.Managed)!=3 || len(c.RoutedIPv6)!=2 || len(c.ContainedIPv6)!=1 ||
		len(c.IPv4ExpectedEgress)!=3 || len(c.IPv4Overrides)!=2 {
		t.Fatalf("unexpected coverage %+v / %v",c,err)
	}
	if c.ContainedIPv6[0].IP!="192.0.2.12" || c.IPv4Overrides["192.0.2.12"]!="main" ||
		c.IPv4ExpectedEgress["192.0.2.12"]!="ppp0" || c.RoutedIPv6[0].IPv4!="192.0.2.10" ||
		c.RoutedIPv6[0].Mark!=0x10000 || c.RoutedIPv6[1].IPv4!="192.0.2.11" || c.RoutedIPv6[1].Mark!=0x60000 {
		t.Fatalf("incorrect partition %+v",c)
	}
	// Caller-owned slices/maps and input changes cannot corrupt the preview.
	c.Managed[0].Destination="wgc5"
	c.RoutedIPv6[0].Mark=0
	c.ContainedIPv6[0].MAC="bad"
	delete(c.IPv4Overrides,"192.0.2.12")
	in.Devices[0].IPv6=IPv6Forward
	again,err:=p.Components()
	if err!=nil || again.Managed[0].Destination!="wgc1" || again.RoutedIPv6[0].Mark!=0x10000 ||
		again.ContainedIPv6[0].MAC!="02:00:00:00:00:12" || again.IPv4Overrides["192.0.2.12"]!="main" {
		t.Fatalf("projection mutated %+v / %v",again,err)
	}
}

func TestCapabilityProjectionAllContainedAndExplicitEmpty(t *testing.T) {
	in:=CapabilityInput{WAN4:"ppp0",Devices:[]CapabilityRequest{
		capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wan",IPv6Contain),
	}}
	p,err:=ProjectCapabilities(in); if err!=nil { t.Fatal(err) }
	c,err:=p.Components()
	if err!=nil || len(c.Managed)!=1 || len(c.RoutedIPv6)!=0 || len(c.ContainedIPv6)!=1 ||
		c.IPv4Overrides["192.0.2.10"]!="main" { t.Fatalf("%+v / %v",c,err) }
	if _,err=(CapabilityProjection{}).Components();err==nil { t.Fatal("zero accepted") }
	in.Devices=nil
	p,err=ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	c,err=p.Components()
	if err!=nil || len(c.Managed)+len(c.RoutedIPv6)+len(c.ContainedIPv6)+len(c.IPv4Overrides)!=0 { t.Fatalf("%+v / %v",c,err) }
}

func TestCapabilityProjectionDualStackParityAndOrdering(t *testing.T) {
	in:=CapabilityInput{WAN4:"ppp0",WAN6:"ppp0",Devices:[]CapabilityRequest{
		capabilityDevice("192.0.2.12","02:00:00:00:00:12","wgc1","wan",IPv6Forward),
		capabilityDevice("192.0.2.10","02:00:00:00:00:10","wgc1","wgc2",IPv6Forward),
	}}
	var plan Plan
	for _,d:=range in.Devices {
		plan.Devices=append(plan.Devices,DevicePlan{IP:d.IP,MAC:d.MAC,Base:d.Base,IPv4Target:d.Destination,IPv6Target:d.Destination,Decision:decision.AdaptiveResult{Destination:d.Destination,Verified:true}})
	}
	legacy,err:=Project(plan,in.WAN4,in.WAN6);if err!=nil { t.Fatal(err) }
	p,err:=ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	c,err:=p.Components()
	if err!=nil || !reflect.DeepEqual(legacy.IPv4Overrides,c.IPv4Overrides) ||
		!reflect.DeepEqual(legacy.IPv4ExpectedEgress,c.IPv4ExpectedEgress) ||
		!reflect.DeepEqual(legacy.IPv6Targets,c.RoutedIPv6) || len(c.ContainedIPv6)!=0 { t.Fatalf("parity mismatch %+v / %v",c,err) }
	in.Devices[0],in.Devices[1]=in.Devices[1],in.Devices[0]
	q,err:=ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	got,err:=q.Components()
	if err!=nil || !reflect.DeepEqual(c,got) { t.Fatalf("ordering mismatch %+v / %v",got,err) }
	in.Devices[0].IPv6=IPv6Contain
	bad,err:=ProjectCapabilities(in)
	if err==nil { t.Fatal("contained VPN accepted") }
	if _,e:=bad.Components();e==nil { t.Fatal("failed projection usable") }
}
