package cycle

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type capabilityKernelFake struct{
	raw capabilityKernelCapture
	calls int
	drift bool
}
func(f *capabilityKernelFake)Run(_ context.Context,n string,args ...string)(string,error){
	keys:=[]string{"ip -4 rule show","ip -6 rule show","iptables -t filter -S","ip6tables -t filter -S","ip6tables -t mangle -S"}
	key:=n+" "+strings.Join(args," ")
	for i,k:=range keys{if key==k{f.calls++;v:=f.raw[i];if f.drift&&f.calls>5{v+="\n"};return v,nil}}
	return "",fmt.Errorf("unexpected command %s",key)
}
func capabilityKernelFixture(j control.CapabilityJournal,after,g4,g6 bool)*capabilityKernelFake{
	f:=&capabilityKernelFake{}
	l:=j.BeforeLedger;active:=j.Firewall.Before
	if after{l=j.AfterLedger;active=j.Firewall.After.Final}
	rules:=func(rows []kernelrules.Rule)string{
		out:="0: from all lookup local\n32766: from all lookup main\n"
		for _,v:=range rows{
			if v.Family==kernelrules.V4{out+=fmt.Sprintf("%d: from %s lookup %s\n",v.Priority,v.Source,v.Table)}else{out+=fmt.Sprintf("%d: from all fwmark 0x%x/0xf0000 lookup %s\n",v.Priority,v.Mark,v.Table)}
		}
		return out
	}
	f.raw[0],f.raw[1]=rules(l.IPv4),rules(l.IPv6)
	f.raw[2],f.raw[3],f.raw[4]="-P FORWARD ACCEPT\n","-P FORWARD ACCEPT\n","-P PREROUTING ACCEPT\n"
	add:=func(c firewall.Chain){
		k:=2;if c.Binary=="ip6tables"{k=3;if c.Table=="mangle"{k=4}}
		f.raw[k]+="-N "+c.Name+"\n"
		for _,row:=range c.Rules{f.raw[k]+="-A "+c.Name+" "+strings.Join(row," ")+"\n"}
	}
	for _,c:=range j.Firewall.Before{add(c)}
	planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
	for i,v:=range j.Stages{if v.Status=="created_complete"{add(planned[i])}}
	for i,c:=range active{
		k:=i+2
		if i==0&&g4||i==1&&g6{f.raw[k]+="-A FORWARD -j "+j.Firewall.After.Temporary[i].Name+"\n"}
		f.raw[k]+="-A "+c.Parent+" -j "+c.Name+"\n"
		f.raw[k]+="-A "+c.Parent+" -j RETURN\n"
	}
	return f
}
func TestCapabilityKernelExactBeforeAndAfter(t *testing.T){
	j:=capabilityJournalFixture(t)
	f:=capabilityKernelFixture(j,false,false,false)
	v,err:=InspectCapabilityKernel(context.Background(),f,j)
	if err!=nil||v.ActiveSide!="before"||v.Guard4!=runtime.CapabilityGuardDetached||f.calls!=10{t.Fatalf("%+v / %v calls %d",v,err,f.calls)}
	j=capabilityAdvanceGuarded(t,j)
	j=capabilityAdvancePhase(t,j,"capability_apply")
	f=capabilityKernelFixture(j,true,true,true)
	v,err=InspectCapabilityKernel(context.Background(),f,j)
	if err!=nil||v.ActiveSide!="after"||v.Guard6!=runtime.CapabilityGuardAttached||len(v.Ledger.IPv6)!=0||f.calls!=10{t.Fatalf("%+v / %v",v,err)}
}
func TestCapabilityKernelRejectsForeignAndMixedEvidence(t *testing.T){
	for _,name:=range []string{"drift","unknown_chain","wrong_table","unknown_reference","mark_collision","extra_rule","mixed_slot","guard_order","wrong_phase","missing_guard"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityAdvanceGuarded(t,capabilityJournalFixture(t))
			j=capabilityAdvancePhase(t,j,"capability_apply")
			f:=capabilityKernelFixture(j,true,true,true)
			switch name{
			case "drift":f.drift=true
			case "unknown_chain":f.raw[2]+="-N NXOTHER\n"
			case "wrong_table":f.raw[4]+="-N NX4TX\n"
			case "unknown_reference":f.raw[2]+="-A FORWARD -j NXOTHER\n"
			case "mark_collision":f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x10000/0xf0000\n"
			case "extra_rule":f.raw[1]+="12101: from all fwmark 0x10000/0xf0000 lookup wgc1\n"
			case "mixed_slot":f.raw[3]=strings.Replace(f.raw[3],"-A FORWARD -j "+j.Firewall.After.Final[1].Name,"-A FORWARD -j "+j.Firewall.Before[1].Name,1)
			case "guard_order":f.raw[2]=strings.Replace(f.raw[2],"-A FORWARD -j NX4TX\n","",1)+"-A FORWARD -j NX4TX\n"
			case "wrong_phase":j.Phase="capability_guard"
			case "missing_guard":f.raw[3]=strings.Replace(f.raw[3],"-A FORWARD -j NX6TX\n","",1)
			}
			if v,err:=InspectCapabilityKernel(context.Background(),f,j);err==nil||v.ActiveSide!=""{t.Fatalf("accepted %+v / %v",v,err)}
		})
	}
}
func TestCapabilityKernelRefusesUnconfirmedStage(t *testing.T){
	j:=capabilityJournalFixture(t)
	c:=j.Firewall.After.Final[0]
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"stage",Name:c.Name,Status:"started"})
	f:=capabilityKernelFixture(j,false,false,false)
	f.raw[2]+="-N "+c.Name+"\n"
	for _,row:=range c.Rules{f.raw[2]+="-A "+c.Name+" "+strings.Join(row," ")+"\n"}
	if _,err:=InspectCapabilityKernel(context.Background(),f,j);err==nil{t.Fatal("unconfirmed object adopted")}
}
