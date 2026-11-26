package routing

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)
func TestProjectionBaseAlternateWANAndMismatch(t *testing.T){
	for _,dest:=range []string{"wgc1","wgc2","wan"} {
		d:=DevicePlan{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Base:"wgc1",IPv4Target:dest,IPv6Target:dest,Decision:decision.AdaptiveResult{Destination:dest,Verified:true}}
		p:=Plan{Devices:[]DevicePlan{d},Simulation:true}
		k,err:=Project(p,"ppp0","ppp0")
		if err!=nil || len(k.IPv6Targets)!=1 || k.IPv6Targets[0].Destination!=dest || k.ApplyEnabled { t.Fatalf("dest=%s k=%+v err=%v",dest,k,err) }
		table:=dest
		if dest=="wan" { table="main" }
		if dest=="wgc1" {
			if len(k.IPv4Overrides)!=0 {t.Fatal("base created override")}
		} else if k.IPv4Overrides[d.IP]!=table {t.Fatalf("wrong IPv4 target %v",k.IPv4Overrides)}
		p.Devices[0].IPv6Target="wgc5"
		if _,err=Project(p,"ppp0","ppp0");err==nil { t.Fatal("split decision accepted") }
		p.Devices[0]=d
		p.Devices[0].Decision.Verified=false
		if _,err=Project(p,"ppp0","ppp0");err==nil {t.Fatal("unverified decision accepted")}
	}
}
