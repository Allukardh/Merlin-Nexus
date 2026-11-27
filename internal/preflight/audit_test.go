package preflight

import(
 "context"
 "fmt"
 "reflect"
 "strings"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)
type fake map[string]string
func(f fake)Run(_ context.Context,n string,args ...string)(string,error){
 if v,ok:=f[n+" "+strings.Join(args," ")];ok{return v,nil};return "",fmt.Errorf("unknown command")
}
func TestConnectedOnlyAndMarkConflict(t *testing.T){
 p,e:=ConnectedPrefixes("default dev ppp0\n192.0.2.0/24 dev br0 proto kernel scope link\n10.0.0.0/8 via 192.0.2.1 dev br0 proto static","br0",true)
 if e!=nil||!reflect.DeepEqual(p,[]string{"192.0.2.0/24"}){t.Fatalf("%v %v",p,e)}
 for _,s:=range []string{"-A PREROUTING -j MARK --set-xmark 0x10000/0xf0000","-A PREROUTING -j CONNMARK --restore-mark","-A PREROUTING -j MARK --set-xmark 0x10000/0x1"}{if len(MarkConflicts(s,nil))!=1{t.Fatal(s)}}
 if len(MarkConflicts("-A PREROUTING -j MARK --set-xmark 0x1/0xff",nil))!=0{t.Fatal("nonoverlapping mark rejected")}
}
func TestCleanAndLegacyCollision(t *testing.T){
 raw:="0: from all lookup local\n32766: from all lookup main"
 s:=discovery.Snapshot{ObservationComplete:true,IntentFingerprint:"fixture",Rules4:raw,Rules6:raw,WAN4:discovery.Routes{Raw:"default dev ppp0\n192.0.2.0/24 dev br0 proto kernel"},WAN6:discovery.Routes{Raw:"default dev ppp0\n2001:db8::/64 dev br0 proto kernel"}}
 f:=fake{"cru l":"","iptables -t filter -S":"-P FORWARD ACCEPT","ip6tables -t filter -S":"-P FORWARD ACCEPT","ip6tables -t mangle -S":"-P PREROUTING ACCEPT"}
 if x:=Audit(context.Background(),f,s,kernelrules.Ledger{},nil);!x.Ready||x.ApplyEnabled{t.Fatalf("%+v",x)}
 f["cru l"]="* * * * * /jffs/addons/merlin-wg-ipv6/current/mwg6 sync --apply #MWG6-SYNC#"
 f["ip6tables -t mangle -S"]="-P PREROUTING ACCEPT\n-N NX6MA\n-A PREROUTING -j MARK --set-mark 0x10000"
 x:=Audit(context.Background(),f,s,kernelrules.Ledger{},nil);if x.Ready||len(x.Issues)!=3{t.Fatalf("%+v",x)}
}
