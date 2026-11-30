package health

import (
 "context"
 "fmt"
 "net/netip"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/decision"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/probe"
)
type pathFixture struct{allLost,wrongRoute bool}
func(f pathFixture)Run(_ context.Context,n string,a ...string)(string,error){
 if n=="ip"&&len(a)==6&&a[2]=="get"{
  iface:=a[5];if f.wrongRoute&&iface=="wgc1"{iface="ppp0"};return a[3]+" dev "+iface,nil
 }
 if n=="ping"||n=="ping6"{
  if a[1]=="wgc1"||f.allLost{return "3 packets transmitted, 0 packets received, 100% packet loss",fmt.Errorf("no replies")}
  return "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 10/12/14 ms",nil
 }
 return "",fmt.Errorf("unexpected command")
}
type tcpFixture struct{mode string;calls int}
func(f *tcpFixture)Connect(_ context.Context,iface string,_ netip.AddrPort,_ time.Duration)probe.TCPStatus{
 f.calls++
 if iface=="wgc1"{
  if f.mode=="unknown"{return probe.TCPUnknown}
  if f.mode=="icmp_only"{return probe.TCPConnected}
  return probe.TCPTimeout
 }
 if f.mode=="global_loss"{return probe.TCPTimeout}
 return probe.TCPConnected
}
func TestTCPIndependentPathCorroboration(t *testing.T){
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 path:=func(n string)discovery.Routes{return discovery.Routes{Interface:n,ReadOK:true,Coverage:true,Raw:"default dev "+n}}
 wan,wg:=path("ppp0"),path("wgc1")
 old:=discovery.Snapshot{ObservedAt:100,ObservationComplete:true,IntentFingerprint:"fixture",WAN4:wan,WAN6:wan,Tunnels:[]discovery.Tunnel{{Name:"wgc1",HandshakeRead:true,HandshakeUnix:90,IPv4:wg,IPv6:wg}}}
 cur:=old;cur.ObservedAt=120
 clock:=func()time.Time{return time.Unix(110,0)}
 for _,tc:=range []struct{mode string;want decision.Health;wrong bool}{
  {"specific_loss",decision.Down,false},
  {"icmp_only",decision.Unknown,false},
  {"unknown",decision.Unknown,false},
  {"global_loss",decision.Unknown,false},
  {"specific_loss",decision.Unknown,true},
 }{
  t.Run(fmt.Sprint(tc),func(t *testing.T){
   d:=&tcpFixture{mode:tc.mode}
   out,e:=MeasureWithTCP(context.Background(),pathFixture{wrongRoute:tc.wrong},d,p,old,clock);if e!=nil{t.Fatal(e)}
   if !tc.wrong&&d.calls!=8{t.Fatalf("calls=%d",d.calls)}
   rank,e:=FreshRanking(p,Sample{Snapshot:old,Result:out},cur,120,0,300,nil);if e!=nil{t.Fatal(e)}
   for _,v:=range rank{if v.Name=="wgc1"&&v.Health!=tc.want{t.Fatalf("rank %+v expected %s",rank,tc.want)}}
   if tc.mode=="specific_loss"&&!tc.wrong{
    changed:=cur;changed.WAN4.Raw="default via 192.0.2.1 dev ppp0";changed.WAN6.Raw="default via fe80::1 dev ppp0"
    rank,e=FreshRanking(p,Sample{Snapshot:old,Result:out},changed,120,0,300,nil);if e!=nil{t.Fatal(e)}
    for _,v:=range rank{if v.Name=="wgc1"&&v.Health!=decision.Unknown{t.Fatalf("stale comparator %+v",rank)}}
   }
  })
 }
}
func TestBoundTCPRejectsUntrustedInputWithoutDial(t *testing.T){
 d:=probe.BoundTCP{}
 for _,iface:=range []string{"","bad interface",strings.Repeat("a",16)}{
  if v:=d.Connect(context.Background(),iface,netip.MustParseAddrPort("1.1.1.1:443"),time.Second);v!=probe.TCPUnknown{t.Fatal(v)}
 }
 if v:=d.Connect(context.Background(),"wgc1",netip.MustParseAddrPort("127.0.0.1:443"),time.Second);v!=probe.TCPUnknown{t.Fatal(v)}
}

func TestWANFamilyMeasurementReusesCorroborationWithoutDuplicateTCP(t *testing.T){
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 route:=func(n string)discovery.Routes{return discovery.Routes{Interface:n,ReadOK:true,Coverage:true,Raw:"default dev "+n}}
 for _,tc:=range []struct{name string;vpn,missing6 bool;legacyCalls,newCalls int;v6 decision.Health}{
  {"healthy",false,false,0,4,decision.Up},
  {"loss_comparator",true,false,8,8,decision.Up},
  {"missing_wan6",false,true,0,2,decision.Unknown},
  {"missing_wan6_with_vpn_loss",true,true,6,6,decision.Unknown},
 }{
  t.Run(tc.name,func(t *testing.T){
   s:=discovery.Snapshot{ObservedAt:100,ObservationComplete:true,IntentFingerprint:"fixture",WAN4:route("ppp0"),WAN6:route("ppp0")}
   if tc.missing6{s.WAN6=discovery.Routes{ReadOK:true,Raw:"2001:db8:1::/64 dev br0 proto kernel"}}
   if tc.vpn{s.Tunnels=[]discovery.Tunnel{{Name:"wgc1",HandshakeRead:true,HandshakeUnix:90,IPv4:route("wgc1"),IPv6:route("wgc1")}}}
   clock:=func()time.Time{return time.Unix(110,0)}
   legacy:=&tcpFixture{}
   _,e:=MeasureWithTCP(context.Background(),pathFixture{},legacy,p,s,clock)
   if e!=nil||legacy.calls!=tc.legacyCalls{t.Fatal("legacy changed",legacy.calls,e)}
   d:=&tcpFixture{}
   out,e:=MeasureWANFamilies(context.Background(),pathFixture{},d,p,s,clock)
   if e!=nil||d.calls!=tc.newCalls||out.ApplyEnabled{t.Fatal("unexpected collection",d.calls,e)}
   cur:=s;cur.ObservedAt=120
   got,e:=FreshWANRouterTCP(p,Sample{Snapshot:s,Result:out},cur,120,0,300)
   if e!=nil||got.IPv4!=decision.Up||got.IPv6!=tc.v6{t.Fatal(got,e)}
   if tc.missing6&&len(out.Evidence[0].IPv6.TCP)!=0{t.Fatal("probed uncovered WAN IPv6")}
  })
 }
}
func TestWANFamilyMeasurementRefusesMissingAdaptersAndIncompleteDiscovery(t *testing.T){
 p,s,_:=wanTCPFixture(t)
 clock:=func()time.Time{return time.Unix(110,0)}
 if _,e:=MeasureWANFamilies(context.Background(),pathFixture{},nil,p,s.Snapshot,clock);e==nil{t.Fatal("missing dialer accepted")}
 d:=&tcpFixture{}
 s.Snapshot.ObservationComplete=false
 if _,e:=MeasureWANFamilies(context.Background(),pathFixture{},d,p,s.Snapshot,clock);e==nil||d.calls!=0{t.Fatal("incomplete discovery accepted",e,d.calls)}
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if _,e:=MeasureWANFamilies(ctx,pathFixture{},d,p,s.Snapshot,clock);e==nil||d.calls!=0{t.Fatal("canceled collection accepted",e)}
}
