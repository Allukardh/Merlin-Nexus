package kernelrules

import (
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func TestCapabilityLedgerSharedWANMarkAndRestoration(t *testing.T) {
	in:=routing.CapabilityInput{WAN4:"ppp0",WAN6:"ppp0",Devices:[]routing.CapabilityRequest{
		{Assignment:routing.Assignment{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Destination:"wan"},Base:"wgc1",IPv6:routing.IPv6Forward},
		{Assignment:routing.Assignment{IP:"192.0.2.11",MAC:"02:00:00:00:00:11",Destination:"wan"},Base:"wgc1",IPv6:routing.IPv6Forward},
		{Assignment:routing.Assignment{IP:"192.0.2.12",MAC:"02:00:00:00:00:12",Destination:"wgc2"},Base:"wgc2",IPv6:routing.IPv6Forward},
	}}
	p,err:=routing.ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	initial,err:=PreviewCapabilityLedger(p,Ledger{})
	if err!=nil || len(initial.IPv4)!=2 || len(initial.IPv6)!=2 || initial.IPv6[1].Mark!=0x60000 { t.Fatalf("%+v / %v",initial,err) }
	prior:=Ledger{IPv4:initial.IPv4,IPv6:initial.IPv6}
	in.Devices[0].IPv6=routing.IPv6Contain
	p,err=routing.ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	one,err:=PreviewCapabilityLedger(p,prior)
	if err!=nil || !reflect.DeepEqual(initial,one) { t.Fatalf("shared mark lost %+v / %v",one,err) }
	in.Devices[1].IPv6=routing.IPv6Contain
	in.WAN6=""
	p,err=routing.ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	both,err:=PreviewCapabilityLedger(p,prior)
	if err!=nil || !reflect.DeepEqual(initial.IPv4,both.IPv4) || len(both.IPv6)!=1 || both.IPv6[0].Mark!=0x20000 { t.Fatalf("incorrect retirement %+v / %v",both,err) }
	in.Devices[0].IPv6=routing.IPv6Forward
	in.WAN6="ppp0"
	p,err=routing.ProjectCapabilities(in);if err!=nil { t.Fatal(err) }
	restored,err:=PreviewCapabilityLedger(p,Ledger{IPv4:both.IPv4,IPv6:both.IPv6})
	if err!=nil || !reflect.DeepEqual(initial,restored) { t.Fatalf("incorrect restoration %+v / %v",restored,err) }
}

func TestCapabilityLedgerRejectsUninitializedAndInvalidPrior(t *testing.T) {
	if _,err:=PreviewCapabilityLedger(routing.CapabilityProjection{},Ledger{});err==nil { t.Fatal("zero accepted") }
	p,err:=routing.ProjectCapabilities(routing.CapabilityInput{});if err!=nil { t.Fatal(err) }
	if _,err=PreviewCapabilityLedger(p,Ledger{IPv6:[]Rule{{Family:V6,Priority:12106,Source:"all",Mark:0x10000,Table:"main"}}});err==nil { t.Fatal("invalid prior accepted") }
	empty,err:=PreviewCapabilityLedger(p,Ledger{})
	if err!=nil || len(empty.IPv4)+len(empty.IPv6)!=0 { t.Fatalf("%+v / %v",empty,err) }
}
