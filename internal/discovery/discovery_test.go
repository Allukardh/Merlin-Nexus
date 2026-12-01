package discovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

type fakeRunner map[string]string

func (f fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	k := name+" "+strings.Join(args, " ")
	if v, ok := f[k]; ok { return v, nil }
	return "", fmt.Errorf("unexpected command %s", k)
}

type fakeFiles struct { reads int; raw string }

func (f *fakeFiles) ReadFile(path string) ([]byte, error) {
	f.reads++
	if path == inventory.VPNDirectorPrimary { return []byte(f.raw), nil }
	return nil, errors.New("missing")
}

func TestReadSingleIntentAndDualFamilyTables(t *testing.T) {
	f := &fakeFiles{raw:"<1>Notebook>192.0.2.10>>WGC1"}
	r := fakeRunner{
		"nvram get dhcp_staticlist": "<02:00:00:00:00:10>192.0.2.10>Notebook",
		"ip -4 rule show": "0: from all lookup local\n32766: from all lookup main",
		"ip -6 rule show": "0: from all lookup local\n32766: from all lookup main",
		"ip -4 route show table main": "default dev ppp0",
		"ip -6 route show table main": "default via fe80::1 dev ppp0",
		"wg show interfaces": "wgc1",
		"wg show wgc1 latest-handshakes": "peer 123",
		"ip -4 route show table wgc1": "0.0.0.0/1 dev wgc1\n128.0.0.0/1 dev wgc1",
		"ip -6 route show table wgc1": "default dev wgc1",
	}
	s := Read(context.Background(), r, f, 150)
	if !s.ObservationComplete || s.ApplyEnabled || f.reads != 1 || len(s.IntentFingerprint) != 64 ||
		len(s.Inventory.Hosts) != 1 || len(s.Tunnels) != 1 || !s.Tunnels[0].IPv4.Coverage || !s.Tunnels[0].IPv6.Coverage {
		t.Fatalf("snapshot=%+v reads=%d", s, f.reads)
	}
	r["ip -6 route show table wgc1"] = "::/1 dev wgc1"
	s = Read(context.Background(), r, f, 151)
	if s.Tunnels[0].IPv6.Coverage { t.Fatal("half default accepted") }
	r["ip -6 route show table main"] = "default dev ppp0\ndefault dev eth0"
	s = Read(context.Background(), r, f, 152)
	if s.ObservationComplete || s.WAN6.Coverage { t.Fatal("ambiguous WAN accepted") }
}

func TestInvalidIntentAndMissingCommandsNeverClaimComplete(t *testing.T) {
	f := &fakeFiles{raw:"<1>Invalid>192.0.2.0/24>>WGC1"}
	s := Read(context.Background(), fakeRunner{}, f, 10)
	if s.ObservationComplete || s.ApplyEnabled || len(s.Issues) == 0 || f.reads != 1 {
		t.Fatalf("snapshot=%+v", s)
	}
}

func TestReadWithoutRequiredWAN6KeepsLegacyStrictAndCoverageHonest(t *testing.T){
	for _,tc:=range []struct{name,raw string;missing,complete,coverage bool}{
		{"absent","2001:db8:1::/64 dev br0 proto kernel",false,true,false},
		{"present","default dev ppp0",false,true,true},
		{"ambiguous","default dev ppp0\ndefault dev eth0",false,false,false},
		{"split","::/1 dev ppp0",false,false,false},
		{"blackhole","blackhole default",false,false,false},
		{"failed","",true,false,false},
	}{
		t.Run(tc.name,func(t *testing.T){
			f:=&fakeFiles{raw:"<1>Notebook>192.0.2.10>>WGC1"}
			r:=fakeRunner{
				"nvram get dhcp_staticlist":"<02:00:00:00:00:10>192.0.2.10>Notebook",
				"ip -4 rule show":"0: from all lookup local\n32766: from all lookup main",
				"ip -6 rule show":"0: from all lookup local\n32766: from all lookup main",
				"ip -4 route show table main":"default dev ppp0",
				"wg show interfaces":"wgc1",
				"wg show wgc1 latest-handshakes":"peer 123",
				"ip -4 route show table wgc1":"default dev wgc1",
				"ip -6 route show table wgc1":"default dev wgc1",
			}
			if !tc.missing{r["ip -6 route show table main"]=tc.raw}
			legacy:=Read(context.Background(),r,f,150)
			got:=ReadWithoutRequiredWAN6(context.Background(),r,f,150)
			if legacy.ObservationComplete!=tc.coverage||got.ObservationComplete!=tc.complete||got.WAN6.Coverage!=tc.coverage||got.WAN6.ReadOK==tc.missing||got.ApplyEnabled{t.Fatalf("legacy %+v / capability %+v",legacy,got)}
			if legacy.IntentFingerprint!=got.IntentFingerprint||got.WAN6.Raw!=tc.raw{t.Fatal("native evidence changed")}
			delete(r,"ip -4 route show table main")
			if ReadWithoutRequiredWAN6(context.Background(),r,f,150).ObservationComplete{t.Fatal("IPv4 failure waived")}
		})
	}
}

func TestPublicIPv6TunnelCoverageObservedMerlinShape(t *testing.T){
	const native="::/3 dev wgc1 metric 1024 pref medium\n2001:db8::53 dev wgc1 metric 1024 pref medium\n2000::/4 dev wgc1 metric 1024 pref medium\n3000::/4 dev wgc1 metric 1024 pref medium\nfc00::/7 dev wgc1 metric 1024 pref medium"
	for _,tc:=range []struct{name,raw,iface string;want bool}{
		{"native",native,"wgc1",true},
		{"single_public","2000::/3 dev wgc1","wgc1",true},
		{"half","2000::/4 dev wgc1","wgc1",false},
		{"half_default","::/1 dev wgc1","wgc1",false},
		{"wrong_interface",strings.Replace(native,"3000::/4 dev wgc1","3000::/4 dev ppp0",1),"wgc1",false},
		{"more_specific",native+"\n2606:4700::/32 dev ppp0","wgc1",false},
		{"negative",native+"\nblackhole 2606:4700::/32","wgc1",false},
		{"multipath",native+"\n2606:4700::/32 nexthop dev wgc1","wgc1",false},
		{"source_specific",native+"\n2606:4700::/32 from 2001:db8::/32 dev wgc1","wgc1",false},
		{"duplicate",native+"\n2000::/4 dev wgc1","wgc1",false},
		{"wan",strings.ReplaceAll(native,"wgc1","ppp0"),"ppp0",false},
	}{
		t.Run(tc.name,func(t *testing.T){if got:=publicIPv6TunnelCoverage(tc.raw,tc.iface);got!=tc.want{t.Fatal(got,tc.want)}})
	}
	f:=&fakeFiles{raw:"<1>Notebook>192.0.2.10>>WGC1"}
	r:=fakeRunner{
		"nvram get dhcp_staticlist":"<02:00:00:00:00:10>192.0.2.10>Notebook",
		"ip -4 rule show":"0: from all lookup local\n32766: from all lookup main",
		"ip -6 rule show":"0: from all lookup local\n32766: from all lookup main",
		"ip -4 route show table main":"default dev ppp0",
		"ip -6 route show table main":"default dev ppp0",
		"wg show interfaces":"wgc1",
		"wg show wgc1 latest-handshakes":"peer 123",
		"ip -4 route show table wgc1":"default dev wgc1",
		"ip -6 route show table wgc1":native,
	}
	s:=Read(context.Background(),r,f,150)
	if !s.ObservationComplete||len(s.Tunnels)!=1||s.Tunnels[0].IPv6.Coverage||!s.Tunnels[0].IPv6.PublicIPv6Coverage||!s.Tunnels[0].IPv6.PolicyCoverage(){t.Fatal(s)}
	r["ip -6 route show table main"]=strings.ReplaceAll(native,"wgc1","ppp0")
	s=Read(context.Background(),r,f,151)
	if s.ObservationComplete||s.WAN6.Coverage||s.WAN6.PublicIPv6Coverage||s.WAN6.PolicyCoverage(){t.Fatal("WAN coverage relaxed",s)}
}
