package routeverify

import(
 "context"
 "fmt"
 "strings"
 "testing"
)

const retireNeighbors="2001:db8:1::10 lladdr 02:00:00:00:00:10 STALE\n2001:db8:1::11 lladdr 02:00:00:00:00:10 REACHABLE\n2001:db8:1::20 lladdr 02:00:00:00:00:20 STALE"
type retireRunner struct{
 responses fake
 calls []string
 reads int
 next string
}
func(r *retireRunner)Run(ctx context.Context,c string,a ...string)(string,error){
 key:=c+" "+strings.Join(a," ");r.calls=append(r.calls,key)
 if key=="ip -6 neigh show dev br0"{r.reads++;if r.reads==2&&r.next!=""{return r.next,nil};return retireNeighbors,nil}
 return r.responses.Run(ctx,c,a...)
}
func retireRouteFixture(t *testing.T)(*retireRunner,[]RetirementDevice,[]Neighbor){
 t.Helper()
 ns,e:=Neighbors(retireNeighbors,"br0");if e!=nil{t.Fatal(e)}
 ds:=[]RetirementDevice{{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",PriorDestination:"wgc2",PriorIPv4Egress:"wgc2",PriorIPv6Egress:"wgc2",PriorMark:0x20000,OwnedIPv4Overlay:true},{IP:"192.0.2.20",MAC:"02:00:00:00:00:20",PriorDestination:"wgc2",PriorIPv4Egress:"wgc2",PriorIPv6Egress:"wgc2",PriorMark:0x20000}}
 r:=&retireRunner{responses:fake{"ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0":"1.1.1.1 dev wgc2 table wgc2","ip -4 route get 1.1.1.1 from 192.0.2.20 iif br0":"1.1.1.1 dev ppp0"}}
 for _,n:=range ns{
  r.responses[fmt.Sprintf("ip -6 route get 2606:4700:4700::1111 from %s iif br0 mark 0x20000",n.Address)]="2606:4700:4700::1111 dev wgc2 table wgc2"
  r.responses[fmt.Sprintf("ip -6 route get 2606:4700:4700::1111 from %s iif br0 mark 0x0",n.Address)]="2606:4700:4700::1111 dev eth0 table main"
 }
 return r,ds,ns
}
func TestRetirementMixedRouteProof(t *testing.T){
 r,ds,ns:=retireRouteFixture(t)
 v,e:=VerifyRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,true)
 if e!=nil||!v.Complete||v.ApplyEnabled||len(v.Devices)!=2||len(v.Devices[0].NativeIPv6)!=2||len(v.Devices[0].PriorMarkedIPv6)!=2||v.Devices[1].IPv4.ExpectedEgress!="ppp0"||r.reads!=2||len(r.calls)!=10{t.Fatal(v,e,r.calls)}
 r.responses["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev ppp0"
 r.calls=nil;r.reads=0
 v,e=VerifyRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,false)
 if e!=nil||!v.Complete||len(r.calls)!=7{t.Fatal(v,e,r.calls)}
 for _,d:=range v.Devices{if len(d.PriorMarkedIPv6)!=0||d.IPv4.ExpectedEgress!="ppp0"{t.Fatal(d)}}
}
func TestRetirementRouteFailureAndNeighborChanges(t *testing.T){
 for _,tc:=range []struct{name string;change func(*retireRunner);hard bool}{
  {"second host IPv4",func(r *retireRunner){r.responses["ip -4 route get 1.1.1.1 from 192.0.2.20 iif br0"]="1.1.1.1 dev wgc2 table wgc2"},false},
  {"privacy address native IPv6",func(r *retireRunner){r.responses["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x0"]="unreachable"},false},
  {"prior marked IPv6",func(r *retireRunner){delete(r.responses,"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::20 iif br0 mark 0x20000")},false},
  {"missing VPN table",func(r *retireRunner){r.responses["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev wgc2"},false},
  {"neighbor disappears",func(r *retireRunner){r.next=strings.Split(retireNeighbors,"\n")[0]},true},
  {"new privacy address",func(r *retireRunner){r.next=retireNeighbors+"\n2001:db8:1::21 lladdr 02:00:00:00:00:20 STALE"},true},
  {"neighbor rebound",func(r *retireRunner){r.next=strings.Replace(retireNeighbors,"00:20 STALE","00:10 STALE",1)},true},
 }{t.Run(tc.name,func(t *testing.T){
  r,ds,ns:=retireRouteFixture(t);tc.change(r)
  v,e:=VerifyRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,true)
  if v.Complete||v.ApplyEnabled||(e!=nil)!=tc.hard{t.Fatal(v,e)}
 })}
 r,ds,ns:=retireRouteFixture(t);r.next=strings.ReplaceAll(retireNeighbors,"STALE","REACHABLE")+"\n2001:db8:1::99 lladdr 02:00:00:00:00:99 STALE"
 if v,e:=VerifyRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,true);e!=nil||!v.Complete{t.Fatal(v,e)}
}
func TestRetirementInvalidScopeNoIO(t *testing.T){
 for _,change:=range []func([]RetirementDevice){
  func(d []RetirementDevice){d[1].IP=d[0].IP},
  func(d []RetirementDevice){d[1].MAC=d[0].MAC},
  func(d []RetirementDevice){d[1].PriorMark=0x30000},
  func(d []RetirementDevice){d[1].PriorIPv6Egress="ppp0"},
 }{
  r,ds,ns:=retireRouteFixture(t);change(ds)
  if v,e:=VerifyRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,true);e==nil||v.Complete||len(r.calls)!=0{t.Fatal(v,e,r.calls)}
 }
 r,ds,ns:=retireRouteFixture(t)
 ctx,cancel:=context.WithCancel(context.Background());cancel()
 if v,e:=VerifyRetirement(ctx,r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns,true);e==nil||v.Complete||len(r.calls)!=0{t.Fatal(v,e,r.calls)}
}

func TestRestoredRetirementIndependentOfNativeMarkZero(t *testing.T){
 r,ds,ns:=retireRouteFixture(t)
 if v,e:=VerifyRestoredRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns);e==nil||v.Complete||len(r.calls)!=0{t.Fatal("mixed rollback accepted",v,e,r.calls)}
 ds[1].OwnedIPv4Overlay=true
 r.responses["ip -4 route get 1.1.1.1 from 192.0.2.20 iif br0"]="1.1.1.1 dev wgc2 table wgc2"
 for _,n:=range ns{delete(r.responses,fmt.Sprintf("ip -6 route get 2606:4700:4700::1111 from %s iif br0 mark 0x0",n.Address))}
 v,e:=VerifyRestoredRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns)
 if e!=nil||!v.Complete||len(v.Devices)!=2||len(r.calls)!=7{t.Fatal(v,e,r.calls)}
 for _,d:=range v.Devices{if len(d.NativeIPv6)!=0||!d.Complete{t.Fatal(d)}}
 for _,c:=range r.calls{if strings.HasSuffix(c,"mark 0x0"){t.Fatal("rollback checked desired native route",c)}}
 r.calls=nil;r.reads=0
 r.responses["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::20 iif br0 mark 0x20000"]="2606:4700:4700::1111 dev eth0"
 if v,e=VerifyRestoredRetirement(context.Background(),r,"br0","1.1.1.1","2606:4700:4700::1111","ppp0","eth0",ds,ns);e!=nil||v.Complete{t.Fatal("second prior route accepted",v,e)}
}
