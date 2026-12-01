package health

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
)

type probeFake struct { values map[string]string; calls []string }
func (f *probeFake) Run(_ context.Context,name string,args ...string)(string,error){
	k:=name+" "+strings.Join(args," ")
	f.calls=append(f.calls,k)
	v,ok:=f.values[k]
	if !ok { return "",errors.New("missing fake") }
	if strings.HasPrefix(v,"ERR:"){return strings.TrimPrefix(v,"ERR:"),errors.New("exit 1")}
	return v,nil
}
func TestPartialLossAndMultipleTargets(t *testing.T){
	r:=discovery.Routes{Interface:"wgc2",ReadOK:true,Coverage:true}
	f:=&probeFake{values:map[string]string{
		"ip -4 route get 8.8.8.8 oif wgc2":"8.8.8.8 dev wgc2 src 10.2.0.2",
		"ip -4 route get 1.1.1.1 oif wgc2":"1.1.1.1 dev wgc2",
		"ping -I wgc2 -c 4 -W 1 8.8.8.8":"ERR:4 packets transmitted, 3 packets received, 25% packet loss\nround-trip min/avg/max = 10/20/30 ms",
		"ping -I wgc2 -c 4 -W 1 1.1.1.1":"ERR:4 packets transmitted, 0 packets received, 100% packet loss",
	}}
	out:=Family(context.Background(),f,r,"-4",[]string{"8.8.8.8","1.1.1.1"},4,1)
	if out.Metric.Health!=decision.Up || out.Metric.LossPct!=62.5 || out.Metric.AvgMS!=20 || out.Metric.Jitter!=20 { t.Fatalf("%+v",out) }
	f.values["ping -I wgc2 -c 4 -W 1 8.8.8.8"]="ERR:4 packets transmitted, 0 packets received, 100% packet loss"
	out=Family(context.Background(),f,r,"-4",[]string{"8.8.8.8","1.1.1.1"},4,1)
	if out.Metric.Health!=decision.Unknown || !out.AllICMPLost { t.Fatalf("%+v",out) }
}
func TestNoProbeIfRouteMismatch(t *testing.T){
	r:=discovery.Routes{Interface:"wgc1",ReadOK:true,Coverage:true}
	f:=&probeFake{values:map[string]string{"ip -6 route get 2606:4700:4700::1111 oif wgc1":"2606:4700:4700::1111 dev ppp0"}}
	out:=Family(context.Background(),f,r,"-6",[]string{"2606:4700:4700::1111"},3,1)
	if out.Metric.Health!=decision.Unknown || len(f.calls)!=1 || out.Targets[0].RouteVerified { t.Fatalf("%+v calls=%v",out,f.calls) }
}

func TestPublicIPv6CoverageStillRequiresBoundTargetProof(t *testing.T){
	r:=discovery.Routes{Interface:"wgc1",ReadOK:true,PublicIPv6Coverage:true}
	f:=&probeFake{values:map[string]string{"ip -6 route get 2606:4700:4700::1111 oif wgc1":"2606:4700:4700::1111 dev ppp0"}}
	out:=Family(context.Background(),f,r,"-6",[]string{"2606:4700:4700::1111"},3,1)
	if out.Metric.Health!=decision.Unknown||len(f.calls)!=1||len(out.Targets)!=1||out.Targets[0].RouteVerified{t.Fatal(out,f.calls)}
	f.calls=nil
	out=Family(context.Background(),f,r,"-4",[]string{"1.1.1.1"},3,1)
	if out.Metric.Health!=decision.Unknown||len(f.calls)!=0{t.Fatal("IPv6 coverage admitted IPv4",out)}
}
