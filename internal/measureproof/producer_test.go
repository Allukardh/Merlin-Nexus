package measureproof

import (
 "context"
 "errors"
 "fmt"
 "net/netip"
 "strings"
 "testing"
 "time"
)

type envReader struct{ reads map[string]string; calls []string; drift bool }
func (r *envReader) Run(_ context.Context,name string,args ...string)(string,error){
 k:=name+" "+strings.Join(args," ");r.calls=append(r.calls,k)
 if r.drift&&k=="ip -6 rule show"&&len(r.calls)>2{return "10000: from all lookup wgc1",nil}
 s,ok:=r.reads[k];if !ok{return "",errors.New("unexpected native request")};return s,nil
}
func nativeFixture(iface string)*envReader{
 in:=envInput(time.Unix(1000,0));m:=[]string{}
 for _,c:=range []string{"PREROUTING","INPUT","FORWARD","OUTPUT","POSTROUTING"}{m=append(m,"-P "+c+" ACCEPT")}
 marks:=[]string{}
 for i:=1;i<=5;i++{m=append(m,fmt.Sprintf("-A PREROUTING -i wgc%d -j MARK --set-xmark 0x1/0x1",i),fmt.Sprintf("-A POSTROUTING -o wgc%d -j MARK --set-xmark 0x1/0x1",i));marks=append(marks,fmt.Sprintf("wgc%d off",i))}
 return &envReader{reads:map[string]string{
 "cat /proc/sys/kernel/random/boot_id":in.BootID+"\n",
 "ip -6 rule show":in.Rules.Raw,
 "ip -6 addr show dev "+iface:"17: "+iface+": <POINTOPOINT,UP,LOWER_UP> mtu 1420\n    inet6 2001:db8::2/64 scope global dynamic\n       valid_lft 100sec preferred_lft 90sec\n    inet6 fe80::1/64 scope link\n       valid_lft forever preferred_lft forever",
 "ip -6 route show table main":in.MainTable.Raw,
 "ip -6 route show table wgc1":in.PathTable.Raw,
 "ip6tables -t mangle -S":strings.Join(m,"\n"),"iptables -t mangle -S":strings.Join(m,"\n"),
 "ip6tables -t filter -S":"-P OUTPUT ACCEPT","ip6tables -t raw -S":"-P OUTPUT ACCEPT",
 "wg show all fwmark":strings.Join(marks,"\n"),"ip -4 rule show":"0: from all lookup local\n32766: from all lookup main","ip -4 route show table main":"default dev ppp0",
 "wg show wgc1 public-key":in.LinkPublicKey,"wg show wgc1 peers":in.PeerPublicKey,"wg show wgc1 endpoints":in.PeerPublicKey+"\t"+in.PeerEndpoint.String(),"wg show wgc1 allowed-ips":in.PeerPublicKey+"\t0.0.0.0/0 ::/0",
 }}
}
func nativeClock(at time.Time)func()time.Time{return func()time.Time{v:=at;at=at.Add(time.Millisecond);return v}}
func captureNative(t *testing.T,r *envReader,iface string,at time.Time)Environment{
 t.Helper();v,e:=readEnvironment(context.Background(),r,iface,netip.MustParseAddrPort("[2606:4700:4700::1111]:443"),nativeClock(at));if e!=nil{t.Fatal(e)};return v
}
func TestNativeProducerWANAndTunnel(t *testing.T){
 at:=time.Unix(1000,0)
 for _,iface:=range []string{"ppp0","wgc1"}{
  r:=nativeFixture(iface);env:=captureNative(t,r,iface,at)
  if !env.valid||!env.at.After(env.started)||env.key.iface!=iface{t.Fatal("bad environment")}
  for _,k:=range r.calls{if strings.Contains(k,"dump")||strings.Contains(k,"private-key")||strings.Contains(k,"preshared-keys")||iface=="ppp0"&&strings.HasPrefix(k,"wg show wgc"){t.Fatal("unexpected read",k)}}
 }
}
func TestNativeProducerRejectsDriftAndAmbiguity(t *testing.T){
 at:=time.Unix(1000,0);target:=netip.MustParseAddrPort("[2606:4700:4700::1111]:443")
 for _,k:=range []string{"ip -6 rule show","ip -6 addr show dev wgc1","ip6tables -t mangle -S","iptables -t mangle -S","wg show all fwmark","wg show wgc1 peers","wg show wgc1 endpoints","wg show wgc1 allowed-ips"}{
  t.Run(k,func(t *testing.T){r:=nativeFixture("wgc1");r.reads[k]+="\ninvalid";if _,e:=readEnvironment(context.Background(),r,"wgc1",target,nativeClock(at));e==nil{t.Fatal("accepted invalid capture")}})
 }
 r:=nativeFixture("wgc1");r.drift=true;if _,e:=readEnvironment(context.Background(),r,"wgc1",target,nativeClock(at));e==nil{t.Fatal("drift admitted")}
 r=nativeFixture("wgc1");delete(r.reads,"ip6tables -t raw -S");if _,e:=readEnvironment(context.Background(),r,"wgc1",target,nativeClock(at));e==nil{t.Fatal("missing read admitted")}
 ctx,cancel:=context.WithCancel(context.Background());cancel();r=nativeFixture("wgc1");if _,e:=readEnvironment(ctx,r,"wgc1",target,nativeClock(at));e==nil||len(r.calls)!=0{t.Fatal("cancelled capture invoked reader")}
}
func TestNativeProducerTransportAndCaptureWindow(t *testing.T){
 at:=time.Unix(1000,0);r:=nativeFixture("wgc1");before:=captureNative(t,r,"wgc1",at)
 in:=envInput(at.Add(time.Second));o:=envObservation(in)
 after:=captureNative(t,nativeFixture("wgc1"),"wgc1",at.Add(2*time.Second))
 bound,e:=BindTCP(o,before,after);if e!=nil{t.Fatal(e)}
 if got:=AssessBoundTCP(bound,after,after.at,time.Minute);got.Status!=TCPConnected{t.Fatal(got)}
 r=nativeFixture("wgc1");r.reads["ip -4 route show table main"]+="\n192.0.2.0/24 dev ppp0"
 changed:=captureNative(t,r,"wgc1",at.Add(3*time.Second));if got:=AssessBoundTCP(bound,changed,changed.at,time.Minute);got.Status!=TCPUnknown{t.Fatal(got)}
 o.ObservedAt=after.started;if _,e:=BindTCP(o,before,after);e==nil{t.Fatal("overlapping capture accepted")}
}
