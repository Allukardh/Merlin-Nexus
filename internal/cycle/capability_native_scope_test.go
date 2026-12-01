package cycle

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type capabilityNativeFiles struct{boot,director,hook string}
func(f *capabilityNativeFiles)ReadFile(path string)([]byte,error){
	switch path{
	case "/proc/sys/kernel/random/boot_id":return []byte(f.boot),nil
	case inventory.VPNDirectorPrimary:return []byte(f.director),nil
	case "/hooks/firewall-start":if f.hook!=""{return []byte(f.hook),nil}
	}
	return nil,os.ErrNotExist
}
type capabilityNativeFake struct{
	*capabilityKernelFake
	values map[string]string
	discoveries int
	commands int
	drift bool
}
func(f *capabilityNativeFake)Run(ctx context.Context,n string,args ...string)(string,error){
	f.commands++
	if err:=ctx.Err();err!=nil{return "",err}
	key:=n+" "+strings.Join(args," ")
	if key=="nvram get dhcp_staticlist"{f.discoveries++}
	if v,ok:=f.values[key];ok{
		if f.drift&&f.discoveries>1&&key=="ip -4 route show table main"{v+="\n198.51.100.0/24 dev ppp0"}
		return v,nil
	}
	return f.capabilityKernelFake.Run(ctx,n,args...)
}
func capabilityNativeFixture(t *testing.T,after bool)(control.CapabilityJournal,MetadataGate,config.AdaptiveProfile,*capabilityNativeFake,*capabilityNativeFiles){
	t.Helper()
	j:=capabilityJournalFixtureScope(t,true)
	var old runtime.Record
	if err:=json.Unmarshal(j.Before,&old);err!=nil{t.Fatal(err)}
	files:=&capabilityNativeFiles{boot:old.BootID,director:"<1>one>192.0.2.10>>WGC1<1>two>192.0.2.11>>WGC2"}
	f:=&capabilityNativeFake{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),values:map[string]string{
		"nvram get dhcp_staticlist":"<02:00:00:00:00:10>192.0.2.10>one<02:00:00:00:00:11>192.0.2.11>two",
		"ip -4 route show table main":"default dev ppp0\n192.0.2.0/24 dev br0 proto kernel",
		"ip -6 route show table main":"default dev ppp0\n2001:db8:1::/64 dev br0 proto kernel",
		"wg show interfaces":"wgc1 wgc2",
		"wg show wgc1 latest-handshakes":"peer 190",
		"wg show wgc2 latest-handshakes":"peer 190",
		"ip -4 route show table wgc1":"default dev wgc1",
		"ip -6 route show table wgc1":"default dev wgc1",
		"ip -4 route show table wgc2":"default dev wgc2",
		"ip -6 route show table wgc2":"default dev wgc2",
		"ip link show":"1: lo: <LOOPBACK>\n2: br0: <UP>\n3: ppp0: <UP>\n4: wgc1: <UP>\n5: wgc2: <UP>",
		"ip -6 neigh show dev br0":"2001:db8:1::10 lladdr 02:00:00:00:00:10 REACHABLE\n2001:db8:1::11 lladdr 02:00:00:00:00:11 REACHABLE",
		"cru l":"",
	}}
	p,err:=config.Adaptive("balanced");if err!=nil{t.Fatal(err)}
	old.ProfileFingerprint,err=p.Fingerprint();if err!=nil{t.Fatal(err)}
	s:=discovery.Read(context.Background(),f,files,200)
	if !s.ObservationComplete||!s.LinkInventoryRead||!s.NeighborsRead{t.Fatal("fixture discovery incomplete",s.Issues,s.LinkIssue,s.NeighborIssue)}
	old.IntentFingerprint=s.IntentFingerprint
	old.LAN.Local4=[]string{"192.0.2.0/24"}
	fw,err:=firewall.Build(old.Projection,old.Projection,old.LAN,old.Kernel.Slot);if err!=nil{t.Fatal(err)}
	old.Kernel.Chains=fw.Final
	in,err:=runtime.LegacyCapabilityInput(old);if err!=nil{t.Fatal(err)}
	in.Devices[0].IPv6="contain_external";in.WAN6=""
	_,envelope,err:=runtime.PrepareCapabilityCommitFromLegacy(old,in,110,120);if err!=nil{t.Fatal(err)}
	raw,err:=json.Marshal(old);if err!=nil{t.Fatal(err)}
	j,err=PrepareCapabilityJournal(raw,envelope);if err!=nil{t.Fatal(err)}
	if after{
		j=capabilityAdvanceGuarded(t,j)
		j=capabilityAdvancePhase(t,j,"capability_apply")
		f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
	}
	f.capabilityKernelFake=capabilityKernelFixture(j,after,after,after)
	f.raw[0]+="10001: from 192.0.2.10 lookup wgc1\n10002: from 192.0.2.11 lookup wgc2\n"
	f.discoveries=0
	g:=MetadataGate{Runner:f,Files:files,Hooks:"/hooks",Clock:func()time.Time{return time.Unix(200,0)}}
	return j,g,p,f,files
}
func TestCapabilityNativeScopeUsesLiveIdentityAndActiveFamilies(t *testing.T){
	for _,after:=range []bool{false,true}{
		t.Run(fmt.Sprint(after),func(t *testing.T){
			j,g,p,f,_:=capabilityNativeFixture(t,after)
			fp,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
			side:="before";if after{side="after"}
			got,err:=g.inspectCapabilityNativeScopeLocked(context.Background(),j,fp,p,side)
			e,_:=runtime.DecodeCapabilityTransition(j.Envelope)
			if err!=nil||got.ActiveSide!=side||got.IntentFingerprint!=e.Request.Binding.IntentFingerprint||got.ProfileFingerprint!=e.Request.Binding.ProfileFingerprint||got.BootID!=j.Identity.BootID||f.discoveries!=2{t.Fatal(got,err,f.discoveries)}
		})
	}
}
func TestCapabilityNativeScopeRefusesChangedEvidence(t *testing.T){
	for _,name:=range []string{"boot","intent","dhcp","base","lan","wan4","vpn6","link","neighbor_read","cron","hook","legacy_firewall","drift","side","digest","wan6_required","wan6_ambiguous"}{
		t.Run(name,func(t *testing.T){
			after:=name!="wan6_required"
			j,g,p,f,files:=capabilityNativeFixture(t,after)
			fp,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
			side:="after";if !after{side="before"}
			switch name{
			case "boot":files.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "intent":files.director=strings.Replace(files.director,"one","edited",1)
			case "dhcp":f.values["nvram get dhcp_staticlist"]=strings.Replace(f.values["nvram get dhcp_staticlist"],"00:10","00:12",1)
			case "base":f.raw[0]=strings.Replace(f.raw[0],"10001: from 192.0.2.10 lookup wgc1","10001: from 192.0.2.10 lookup wgc2",1)
			case "lan":f.values["ip -6 route show table main"]="2001:db8:2::/64 dev br0 proto kernel"
			case "wan4":f.values["ip -4 route show table main"]="default dev eth0\n192.0.2.0/24 dev br0 proto kernel"
			case "vpn6":f.values["ip -6 route show table wgc2"]="::/1 dev wgc2"
			case "link":f.values["ip link show"]="1: lo: <UP>\n2: br0: <UP>\n3: ppp0: <UP>"
			case "neighbor_read":delete(f.values,"ip -6 neigh show dev br0")
			case "cron":f.values["cru l"]="avpctl"
			case "hook":files.hook="mwg6"
			case "legacy_firewall":f.raw[2]+="-N mwg6\n"
			case "drift":f.drift=true
			case "side":side="before"
			case "digest":fp="wrong"
			case "wan6_required":f.values["ip -6 route show table main"]="2001:db8:1::/64 dev br0 proto kernel"
			case "wan6_ambiguous":f.values["ip -6 route show table main"]="default dev ppp0\ndefault dev eth0\n2001:db8:1::/64 dev br0 proto kernel"
			}
			got,err:=g.inspectCapabilityNativeScopeLocked(context.Background(),j,fp,p,side)
			if err==nil||got!=(capabilityNativeScope{}){t.Fatal("accepted unsafe evidence",got,err)}
		})
	}
}

func TestCapabilityNativeScopeAcceptsObservedPublicTunnelCoverage(t *testing.T){
	j,g,p,f,_:=capabilityNativeFixture(t,true)
	fp,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
	f.values["ip -6 route show table wgc2"]="::/3 dev wgc2 metric 1024 pref medium\n2001:db8::53 dev wgc2 metric 1024 pref medium\n2000::/4 dev wgc2 metric 1024 pref medium\n3000::/4 dev wgc2 metric 1024 pref medium\nfc00::/7 dev wgc2 metric 1024 pref medium"
	if got,e:=g.inspectCapabilityNativeScopeLocked(context.Background(),j,fp,p,"after");e!=nil||got.ActiveSide!="after"{t.Fatal(got,e)}
	f.values["ip -6 route show table wgc2"]+="\n2606:4700::/32 dev ppp0"
	if got,e:=g.inspectCapabilityNativeScopeLocked(context.Background(),j,fp,p,"after");e==nil||got!=(capabilityNativeScope{}){t.Fatal("conflicting more-specific route accepted",got,e)}
}
