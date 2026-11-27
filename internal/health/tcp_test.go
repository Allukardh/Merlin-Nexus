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
