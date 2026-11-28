package measureproof

import (
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func envInput(at time.Time) EnvironmentInput {
	read := func(s string) NativeRead { return NativeRead{true, s} }
	return EnvironmentInput{At: at, BootID: "12345678-1234-1234-1234-123456789abc", Interface: "wgc1", IfIndex: 17, Target: netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),
		Addresses: read("2001:db8::2/64"), MainTable: read("default dev ppp0"), PathTable: read("2000::/4 dev wgc1\n3000::/4 dev wgc1"), Rules: read("0: from all lookup local\n32766: from all lookup main"), Mangle: read("-P OUTPUT ACCEPT"), Filter: read("-P OUTPUT ACCEPT"), RawFirewall: read("-P OUTPUT ACCEPT"),
		LinkPublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 32))), PeerPublicKey: base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32))), PeerEndpoint: netip.MustParseAddrPort("192.0.2.1:51820"), PeerAllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
}
func mustCapture(t *testing.T, in EnvironmentInput) Environment {
	t.Helper()
	e, err := CaptureEnvironment(in)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
func envObservation(in EnvironmentInput) TCPObservation {
	return TCPObservation{Interface: in.Interface, Target: in.Target, Mark: 0x40000000, ObservedAt: in.At, Table: TargetTable(in.PathTable.Raw, true, in.Interface, in.Target.Addr()), RouteVerified: true, SocketVerified: true, PreflightPassed: true, PostflightPassed: true, BaselineRestored: true, DialInvoked: true, Status: TCPConnected, ElapsedKnown: true, ConnectElapsed: 40 * time.Millisecond}
}
func TestEnvironmentBindingAndFreshness(t *testing.T) {
	at := time.Unix(1000, 0)
	in := envInput(at)
	before := mustCapture(t, in)
	in.At = at.Add(time.Second)
	o := envObservation(in)
	in.At = at.Add(2 * time.Second)
	after := mustCapture(t, in)
	bound, e := BindTCP(o, before, after)
	if e != nil {
		t.Fatal(e)
	}
	got := AssessBoundTCP(bound, after, in.At, 30*time.Second)
	if got.Status != TCPConnected || got.ConnectedElapsed == nil || *got.ConnectedElapsed != 40*time.Millisecond {
		t.Fatal(got)
	}
	for _, c := range []struct {
		now time.Time
		age time.Duration
	}{{at, time.Minute}, {at.Add(40 * time.Second), time.Minute}, {at.Add(3 * time.Second), time.Second}, {at.Add(3 * time.Second), MaxBoundTCPAge + time.Second}} {
		if got := AssessBoundTCP(bound, after, c.now, c.age); got.Status != TCPUnknown {
			t.Fatal(got)
		}
	}
	in.At = at.Add(40 * time.Second)
	fresh := mustCapture(t, in)
	if got := AssessBoundTCP(bound, fresh, in.At, time.Minute); got.Status != TCPConnected {
		t.Fatal(got)
	}
}
func TestEnvironmentChangesInvalidate(t *testing.T) {
	at := time.Unix(1000, 0)
	in := envInput(at)
	before := mustCapture(t, in)
	in.At = at.Add(time.Second)
	o := envObservation(in)
	in.At = at.Add(2 * time.Second)
	stable := mustCapture(t, in)
	bound, e := BindTCP(o, before, stable)
	if e != nil {
		t.Fatal(e)
	}
	for i, change := range []func(*EnvironmentInput){
		func(v *EnvironmentInput) { v.BootID = "12345678-1234-1234-1234-123456789abd" }, func(v *EnvironmentInput) { v.IfIndex++ },
		func(v *EnvironmentInput) { v.Addresses.Raw += "\n2001:db8::3/64" }, func(v *EnvironmentInput) { v.MainTable.Raw += "\n2001:db8::/64 dev ppp0" },
		func(v *EnvironmentInput) { v.PathTable.Raw += "\nfc00::/7 dev wgc1" }, func(v *EnvironmentInput) { v.Rules.Raw += "\n100: from all lookup main" },
		func(v *EnvironmentInput) { v.Mangle.Raw += "\n-A OUTPUT -j ACCEPT" }, func(v *EnvironmentInput) { v.Filter.Raw += "\n-A INPUT -j DROP" }, func(v *EnvironmentInput) { v.RawFirewall.Raw += "\n-A OUTPUT -j ACCEPT" },
		func(v *EnvironmentInput) { v.PeerEndpoint = netip.MustParseAddrPort("192.0.2.2:51820") }, func(v *EnvironmentInput) {
			v.PeerPublicKey = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("c", 32)))
		},
		func(v *EnvironmentInput) { v.PeerAllowedIPs = []netip.Prefix{netip.MustParsePrefix("::/0")} }, func(v *EnvironmentInput) { v.Target = netip.MustParseAddrPort("[2001:4860:4860::8888]:443") },
	} {
		v := in
		change(&v)
		v.At = at.Add(3 * time.Second)
		after := mustCapture(t, v)
		if _, e := BindTCP(o, before, after); e == nil {
			t.Fatalf("change %d admitted", i)
		}
		if got := AssessBoundTCP(bound, after, v.At, time.Minute); got.Status != TCPUnknown {
			t.Fatalf("change %d %+v", i, got)
		}
	}
}
func TestEnvironmentRejectsIncomplete(t *testing.T) {
	at := time.Unix(1000, 0)
	for i, change := range []func(*EnvironmentInput){func(v *EnvironmentInput) { v.BootID = "" }, func(v *EnvironmentInput) { v.IfIndex = 0 }, func(v *EnvironmentInput) { v.Rules.OK = false }, func(v *EnvironmentInput) { v.Filter.Raw = "" }, func(v *EnvironmentInput) { v.PeerPublicKey = "secret" }, func(v *EnvironmentInput) { v.PeerEndpoint = netip.AddrPort{} }, func(v *EnvironmentInput) { v.PeerAllowedIPs = []netip.Prefix{netip.MustParsePrefix("fc00::/7")} }, func(v *EnvironmentInput) { v.PathTable.Raw = "blackhole 2000::/3" }, func(v *EnvironmentInput) { v.Target = netip.MustParseAddrPort("[::1]:443") }} {
		in := envInput(at)
		change(&in)
		if _, e := CaptureEnvironment(in); e == nil {
			t.Fatalf("case %d admitted", i)
		}
	}
}
func TestBindRejectsWrongProofAndWindow(t *testing.T) {
	at := time.Unix(1000, 0)
	in := envInput(at)
	before := mustCapture(t, in)
	in.At = at.Add(time.Second)
	o := envObservation(in)
	in.At = at.Add(2 * time.Second)
	stable := mustCapture(t, in)
	if _, e := BindTCP(o, before, before); e == nil {
		t.Fatal("same capture admitted")
	}
	for i, change := range []func(*TCPObservation){func(v *TCPObservation) { v.EnvironmentID = "caller-id" }, func(v *TCPObservation) { v.Mark = 0 }, func(v *TCPObservation) { v.BaselineRestored = false }, func(v *TCPObservation) {
		v.Table = TableEvidence{Status: TableCandidate, Prefix: netip.MustParsePrefix("::/0")}
	}, func(v *TCPObservation) { v.ObservedAt = at.Add(3 * time.Second) }, func(v *TCPObservation) { v.Status = "connect_error" }} {
		v := o
		change(&v)
		if _, e := BindTCP(v, before, stable); e == nil {
			t.Fatalf("case %d admitted", i)
		}
	}
	in.At = at.Add(MaxCaptureSpan + time.Second)
	after := mustCapture(t, in)
	if _, e := BindTCP(o, before, after); e == nil {
		t.Fatal("wide window admitted")
	}
}
