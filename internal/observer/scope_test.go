package observer

import(
 "reflect"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/ipv6"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
)
func projection(t *testing.T,d string)routing.KernelProjection{
 t.Helper()
 targets,e:=ipv6.BuildEffectiveTargets([]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:d},{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"}},"ppp0");if e!=nil{t.Fatal(e)}
 out:=routing.KernelProjection{IPv6Targets:targets,IPv4ExpectedEgress:map[string]string{"192.0.2.10":d,"192.0.2.11":"wgc1"},IPv4Overrides:map[string]string{}}
 if d=="wan"{out.IPv4ExpectedEgress["192.0.2.10"]="ppp0";out.IPv4Overrides["192.0.2.10"]="main"}
 return out
}
func TestScopeChecksOnlyChangedIdentity(t *testing.T){
 a,b:=projection(t,"wgc1"),projection(t,"wan")
 changed:=affectedIPs(a,b)
 if !reflect.DeepEqual(changed,map[string]bool{"192.0.2.10":true}){t.Fatal(changed)}
 p:=scopeProjection(b,changed,nil)
 if len(p.IPv6Targets)!=1||p.IPv6Targets[0].Destination!="wan"||len(p.IPv4ExpectedEgress)!=1||p.IPv4Overrides["192.0.2.10"]!="main"{t.Fatal(p)}
 st:=runtime.Record{Kernel:kernelbackend.State{Assignments:[]routing.Assignment{{IP:"192.0.2.10",Destination:"wan"},{IP:"192.0.2.11",Destination:"wgc1"}}}}
 if !reflect.DeepEqual(required(st,changed),[]string{"wan"}){t.Fatal(required(st,changed))}
 if len(scopeProjection(a,changed,func(v ipv6.Target)bool{return v.Destination=="wgc1"}).IPv6Targets)!=0{t.Fatal("structural exception not scoped")}
 if len(affectedIPs(a,a))!=0{t.Fatal("no-op marked changed")}
}
