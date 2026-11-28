package measureproof

import (
	"net/netip"
	"testing"
	"time"
)

func TestTargetTableMerlinSplit(t *testing.T){
	raw:="::/3 dev wgc1 metric 1024 pref medium\n2000::/4 dev wgc1 metric 1024 pref medium\n3000::/4 dev wgc1 metric 1024 pref medium\nfc00::/7 dev wgc1\n2a07:b944::2:1 dev wgc1"
	for _,s:=range []string{"2606:4700:4700::1111","2001:4860:4860::8888","3000::1"}{
		got:=TargetTable(raw,true,"wgc1",netip.MustParseAddr(s))
		if got.Status!=TableCandidate||got.Prefix.Bits()!=4{t.Fatalf("%s %+v",s,got)}
	}
	for _,s:=range []string{"fc00::1","fe80::1","::1","::ffff:192.0.2.1","192.0.2.1"}{
		if got:=TargetTable(raw,true,"wgc1",netip.MustParseAddr(s));got.Status!=TableUnknown{t.Fatalf("%s %+v",s,got)}
	}
}

func TestTargetTableLongestAndUnknown(t *testing.T){
	a:=netip.MustParseAddr("2606:4700:4700::1111")
	for _,v:=range []struct{raw string;want TableStatus}{
		{"default via fe80::1 dev ppp0 proto ra metric 1024 pref medium",TableOtherDevice},
		{"2000::/3 dev wgc1\nblackhole 2606:4700::/32 metric 100",TableBlocked},
		{"2000::/3 dev wgc1\nthrow 2606:4700::/32",TableBlocked},
		{"2000::/3 dev wgc1\n2606:4700::/32 dev wgc2",TableOtherDevice},
		{"2000::/3 dev wgc1\n2606:4700::/32 dev wgc1\n2606:4700::/32 dev wgc1 metric 200",TableUnknown},
		{"2000::/3 dev wgc1\n2606:4700::/32 from 2001:db8::/64 dev wgc1",TableUnknown},
		{"2000::/3 dev wgc1\n2606:4700::/32 nexthop via fe80::1 dev wgc1",TableUnknown},
		{"2000::/3 dev wgc1\n2606:4700::/32 dev wgc1 linkdown",TableUnknown},
		{"2000::/3 dev wgc1\n2606:4700::/32 dev wgc1 expires 2sec",TableUnknown},
		{"2000::/3 dev wgc1\nmalformed row",TableUnknown},
		{"2000::/3 dev wgc1\n2606:4700:4700::1111 dev wgc1",TableCandidate},
		{"3000::/4 dev wgc1",TableNoMatch},
		{"",TableNoMatch},
	}{
		if got:=TargetTable(v.raw,true,"wgc1",a);got.Status!=v.want{t.Fatalf("%q got %+v want %s",v.raw,got,v.want)}
	}
	if got:=TargetTable("default dev wgc1",false,"wgc1",a);got.Status!=TableUnknown{t.Fatal(got)}
	if got:=TargetTable("default dev eth0",true,"eth0",a);got.Status!=TableUnknown{t.Fatal(got)}
}
func sampleTCP(now time.Time)TCPObservation{
	target:=netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
	return TCPObservation{Interface:"wgc1",Target:target,Mark:0x40000000,EnvironmentID:"example",ObservedAt:now,
	Table:TargetTable("2000::/4 dev wgc1",true,"wgc1",target.Addr()),RouteVerified:true,SocketVerified:true,
	PreflightPassed:true,PostflightPassed:true,BaselineRestored:true,DialInvoked:true,Status:TCPConnected,
	ConnectElapsed:40*time.Millisecond,ElapsedKnown:true}
}
func TestTCPRequiresFreshCompleteEvidence(t *testing.T){
	now:=time.Unix(1000,0)
	o:=sampleTCP(now)
	got:=AssessTCP(o,now,30*time.Second,"example")
	if got.Status!=TCPConnected||got.ConnectedElapsed==nil||*got.ConnectedElapsed!=40*time.Millisecond{t.Fatal(got)}
	for i,edit:=range []func(*TCPObservation){
		func(o *TCPObservation){o.RouteVerified=false},
		func(o *TCPObservation){o.SocketVerified=false},
		func(o *TCPObservation){o.PreflightPassed=false},
		func(o *TCPObservation){o.PostflightPassed=false},
		func(o *TCPObservation){o.BaselineRestored=false},
		func(o *TCPObservation){o.DialInvoked=false},
		func(o *TCPObservation){o.Table.Status=TableBlocked},
		func(o *TCPObservation){o.Table.Prefix=netip.MustParsePrefix("3000::/4")},
		func(o *TCPObservation){o.Mark=0},
		func(o *TCPObservation){o.Interface="ppp0"},
		func(o *TCPObservation){o.EnvironmentID="changed"},
		func(o *TCPObservation){o.ObservedAt=now.Add(-31*time.Second)},
		func(o *TCPObservation){o.ObservedAt=now.Add(time.Second)},
		func(o *TCPObservation){o.ElapsedKnown=false},
		func(o *TCPObservation){o.ConnectElapsed=-time.Second},
		func(o *TCPObservation){o.Status="connect_error"},
	}{
		v:=o;edit(&v)
		if g:=AssessTCP(v,now,30*time.Second,"example");g.Status!=TCPUnknown||g.ConnectedElapsed!=nil{t.Fatalf("case %d %+v",i,g)}
	}
}
func TestTCPNegativeOutcomesNotTiming(t *testing.T){
	now:=time.Unix(1000,0)
	for _,status:=range []TCPStatus{TCPRefused,TCPTimeout}{
		o:=sampleTCP(now);o.Status=status
		g:=AssessTCP(o,now,time.Minute,"example")
		if g.Status!=status||g.ConnectedElapsed!=nil{t.Fatal(g)}
	}
	o:=sampleTCP(now);o.Interface="ppp0";o.Mark=0
	o.Table=TargetTable("default dev ppp0",true,"ppp0",o.Target.Addr())
	if g:=AssessTCP(o,now,time.Minute,"example");g.Status!=TCPConnected{t.Fatal(g)}
}
