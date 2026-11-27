package firewall

import(
	"strings"
	"testing"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
)
func projection(t *testing.T,d string)routing.KernelProjection{
	t.Helper()
	hosts:=[]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:d},{IPv4:"192.0.2.11",MAC:"02:00:00:00:00:11",Interface:"wgc1"}}
	targets,err:=ipv6.BuildEffectiveTargets(hosts,"ppp0");if err!=nil{t.Fatal(err)}
	v4:=d;if d=="wan"{v4="ppp0"}
	return routing.KernelProjection{IPv4ExpectedEgress:map[string]string{"192.0.2.10":v4,"192.0.2.11":"wgc1"},IPv6Targets:targets}
}
func joined(c Chain)string{
	var rows []string;for _,r:=range c.Rules{rows=append(rows,strings.Join(r," "))};return strings.Join(rows,"\n")
}
func TestGuardAndMarkPlanScopesOnlyChangedMAC(t *testing.T){
	old,next:=projection(t,"wgc1"),projection(t,"wan")
	lan:=LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"},Local6:[]string{"2001:db8:1::/64"}}
	p,err:=Build(old,next,lan,"B");if err!=nil{t.Fatal(err)}
	if len(p.AffectedMACs)!=1 || p.AffectedMACs[0]!="02:00:00:00:00:10"{t.Fatalf("affected=%v",p.AffectedMACs)}
	for _,c:=range p.Temporary{if strings.Contains(joined(c),"02:00:00:00:00:11") || !strings.Contains(joined(c),"-j DROP"){t.Fatalf("temporary=%+v",c)}}
	if !strings.Contains(joined(p.Final[0]),"-d 192.0.2.0/24 -o br0 -j RETURN") || !strings.Contains(joined(p.Final[0]),"! -o ppp0 -j DROP"){t.Fatal(joined(p.Final[0]))}
	if !strings.Contains(joined(p.Final[1]),"-d 2000::/3 ! -o ppp0 -j DROP"){t.Fatal(joined(p.Final[1]))}
	mark:=joined(p.Final[2])
	if strings.Index(mark,"-d 2001:db8:1::/64 -j RETURN")<0 || strings.Index(mark,"-d 2001:db8:1::/64 -j RETURN")>strings.Index(mark,"--set-xmark 0x60000/0xf0000"){t.Fatal(mark)}
	p,err=Build(next,next,lan,"A");if err!=nil || len(p.AffectedMACs)!=0 || len(p.Temporary[0].Rules)!=0{t.Fatalf("no-op=%+v %v",p,err)}
}
func TestRejectInvalidScopeAndUnpairedEgress(t *testing.T){
	p:=projection(t,"wgc2")
	if _,err:=Build(p,p,LAN{Interface:"br0",Local4:[]string{"0.0.0.0/0"}},"A");err==nil{t.Fatal("accepted broad exemption")}
	p.IPv4ExpectedEgress["192.0.2.12"]="wan"
	if _,err:=Build(routing.KernelProjection{},p,LAN{Interface:"br0"},"A");err==nil{t.Fatal("accepted unpaired IPv4")}
}

func TestOverlayOnlyChangeGuardsExactlyOneMAC(t *testing.T){
 old,next:=projection(t,"wgc2"),projection(t,"wgc2")
 old.IPv4Overrides=map[string]string{"192.0.2.10":"wgc2"}
 p,e:=Build(old,next,LAN{Interface:"br0"},"B")
 if e!=nil||len(p.AffectedMACs)!=1||p.AffectedMACs[0]!="02:00:00:00:00:10"{t.Fatalf("%+v %v",p,e)}
 for _,c:=range p.Temporary{if strings.Contains(joined(c),"02:00:00:00:00:11"){t.Fatal("unaffected MAC guarded")}}
 old.IPv4Overrides["192.0.2.99"]="wgc1"
 if _,e=Build(old,next,LAN{Interface:"br0"},"B");e==nil{t.Fatal("orphan override accepted")}
}
