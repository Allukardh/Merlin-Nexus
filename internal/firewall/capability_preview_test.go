package firewall

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func capabilityFixture(t *testing.T,in routing.CapabilityInput) routing.CapabilityProjection {
	t.Helper()
	p,err:=routing.ProjectCapabilities(in)
	if err!=nil { t.Fatal(err) }
	return p
}

func TestCapabilityFirewallSameWANGuardAndIsolation(t *testing.T) {
	wan:=containmentRequest("192.0.2.10","02:00:00:00:00:10","wan",routing.IPv6Forward)
	vpn:=containmentRequest("192.0.2.11","02:00:00:00:00:11","wgc2",routing.IPv6Forward)
	in:=routing.CapabilityInput{WAN4:"ppp0",WAN6:"ppp0",Devices:[]routing.CapabilityRequest{vpn,wan}}
	healthy:=capabilityFixture(t,in)
	in.Devices[1].IPv6=routing.IPv6Contain
	in.WAN6=""
	degraded:=capabilityFixture(t,in)
	lan:=LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"},Local6:[]string{"2001:db8:1::/64","fd00:1::/64"}}
	down,err:=PreviewCapabilityFirewall(healthy,degraded,lan)
	if err!=nil { t.Fatal(err) }
	up,err:=PreviewCapabilityFirewall(degraded,healthy,lan)
	if err!=nil { t.Fatal(err) }
	want:=[]string{"-i","br0","-m","mac","--mac-source",wan.MAC,"-j","DROP"}
	for _,p:=range []CapabilityFirewallPreview{down,up} {
		if !reflect.DeepEqual(p.AffectedMACs,[]string{wan.MAC}) || len(p.GuardIPv6)!=3 || !reflect.DeepEqual(p.GuardIPv6[2],want) {
			t.Fatalf("wrong guarded identity or incomplete IPv6 block %+v",p)
		}
		for _,rules:=range [][][]string{p.GuardIPv4,p.GuardIPv6} {
			if strings.Contains(joined(Chain{Rules:rules}),vpn.MAC) { t.Fatal("unaffected VPN guarded") }
		}
	}
	filter:=joined(Chain{Rules:down.FinalIPv6})
	if !strings.Contains(filter,strings.Join(want," ")) || !strings.Contains(filter,"-d fd00:1::/64 -o br0 -j RETURN") ||
		!strings.Contains(filter,"-d 2000::/3 ! -o wgc2 -j DROP") { t.Fatal(filter) }
	mark:=joined(Chain{Rules:down.IPv6Mark})
	if strings.Contains(mark,wan.MAC) || !strings.Contains(mark,"--set-xmark 0x20000/0xf0000") { t.Fatal(mark) }
	mark=joined(Chain{Rules:up.IPv6Mark})
	if !strings.Contains(mark,"--set-xmark 0x60000/0xf0000") { t.Fatal(mark) }
	hold,err:=PreviewCapabilityFirewall(degraded,degraded,lan)
	if err!=nil || len(hold.AffectedMACs)+len(hold.GuardIPv4)+len(hold.GuardIPv6)!=0 { t.Fatalf("no-op %+v / %v",hold,err) }
}

func TestCapabilityFirewallDualStackParity(t *testing.T) {
	// Match the legacy fixture's identity, order and effective override.
	lan:=LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"},Local6:[]string{"2001:db8:1::/64"}}
	before,after:=projection(t,"wgc1"),projection(t,"wan")
	after.IPv4Overrides=map[string]string{"192.0.2.10":"main"}
	legacy,err:=Build(before,after,lan,"B")
	if err!=nil { t.Fatal(err) }
	in:=routing.CapabilityInput{WAN4:"ppp0",WAN6:"ppp0",Devices:[]routing.CapabilityRequest{
		containmentRequest("192.0.2.10","02:00:00:00:00:10","wgc1",routing.IPv6Forward),
		containmentRequest("192.0.2.11","02:00:00:00:00:11","wgc1",routing.IPv6Forward),
	}}
	a:=capabilityFixture(t,in)
	in.Devices[0].Destination="wan"
	b:=capabilityFixture(t,in)
	got,err:=PreviewCapabilityFirewall(a,b,lan)
	want:=CapabilityFirewallPreview{FinalIPv4:legacy.Final[0].Rules,FinalIPv6:legacy.Final[1].Rules,
		IPv6Mark:legacy.Final[2].Rules,GuardIPv4:legacy.Temporary[0].Rules,GuardIPv6:legacy.Temporary[1].Rules,AffectedMACs:legacy.AffectedMACs}
	if err!=nil || !reflect.DeepEqual(got,want) { t.Fatalf("parity got %+v / %v, want %+v",got,err,want) }
}

func TestCapabilityFirewallRejectsIntentAndScope(t *testing.T) {
	in:=routing.CapabilityInput{WAN4:"ppp0",Devices:[]routing.CapabilityRequest{
		containmentRequest("192.0.2.10","02:00:00:00:00:10","wan",routing.IPv6Contain),
	}}
	a:=capabilityFixture(t,in)
	lan:=LAN{Interface:"br0"}
	for _,name:=range []string{"zero","base","membership","mac","ip","lan","prefix4","prefix6"} {
		t.Run(name,func(t *testing.T){
			next:=in
			next.Devices=append([]routing.CapabilityRequest(nil),in.Devices...)
			l:=lan
			switch name {
			case "base":next.Devices[0].Base="wgc2"
			case "membership":next.Devices=nil
			case "mac":next.Devices[0].MAC="02:00:00:00:00:11"
			case "ip":next.Devices[0].IP="192.0.2.11"
			case "lan":l.Interface="br1"
			case "prefix4":l.Local4=[]string{"0.0.0.0/0"}
			case "prefix6":l.Local6=[]string{"::/0"}
			}
			b:=capabilityFixture(t,next)
			if name=="zero" { b=routing.CapabilityProjection{} }
			if got,err:=PreviewCapabilityFirewall(a,b,l);err==nil || !reflect.DeepEqual(got,CapabilityFirewallPreview{}) { t.Fatalf("invalid accepted %+v / %v",got,err) }
		})
	}
}
