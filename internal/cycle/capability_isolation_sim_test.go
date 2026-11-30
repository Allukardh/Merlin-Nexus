package cycle

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only invariant for an unaffected identity: at every modeled write,
// at least one complete final chain is reachable before the native tail;
// every reachable final chain has identical rows for this MAC. Its exact
// required routing rules are present, including shared IPv6 marks.
// This is structural continuity, not a packet delivery or native audit.
func capabilitySimUnchanged(j control.CapabilityJournal,f *capabilityKernelFake,ip,mac string)error{
	e,err:=runtime.DecodeCapabilityTransition(j.Envelope)
	if err!=nil{return err}
	var old,next routing.CapabilityRow
	for _,v:=range e.Preview.Before.Managed{if v.IP==ip{old=v}}
	for _,v:=range e.Preview.After.Managed{if v.IP==ip{next=v}}
	if old.IP==""||old.MAC!=mac||old!=next||old.IPv6!=routing.IPv6Forward{return fmt.Errorf("fixture identity not unchanged")}
	rows:=func(c firewall.Chain)[][]string{
		var out [][]string
		for _,r:=range c.Rules{
			for i:=0;i+1<len(r);i++{if r[i]=="--mac-source"&&r[i+1]==mac{out=append(out,r);break}}
		}
		return out
	}
	for _,c:=range j.Firewall.After.Temporary{if len(rows(c))!=0{return fmt.Errorf("unchanged MAC guarded")}}
	for i,c:=range j.Firewall.Before{
		k:=i+2
		n:=j.Firewall.After.Final[i]
		want:=rows(c)
		if len(want)==0||!reflect.DeepEqual(want,rows(n)){return fmt.Errorf("unchanged rule bodies differ")}
		attached:=0
		for _,v:=range []firewall.Chain{c,n}{
			o,err:=firewall.InspectTable(v,f.raw[k])
			if err!=nil{return err}
			if o.Attached{
				if !o.Complete{return fmt.Errorf("partial active chain")}
				attached++
				// Guard (if present) and both exact final jumps precede
				// the known native tail in this fixture.
				limit:=2;if i<2{limit=3}
				if o.Position>limit{return fmt.Errorf("late final chain")}
				jump:=strings.Index(f.raw[k],"-A "+v.Parent+" -j "+v.Name+"\n")
				tail:=strings.Index(f.raw[k],"-A "+v.Parent+" -j RETURN\n")
				if jump<0||tail<0||jump>=tail{return fmt.Errorf("native tail before final chain")}
			}
		}
		if attached==0{return fmt.Errorf("unaffected identity lost active chain")}
	}
	v4,err:=kernelrules.ParseReserved(kernelrules.V4,f.raw[0]);if err!=nil{return err}
	v6,err:=kernelrules.ParseReserved(kernelrules.V6,f.raw[1]);if err!=nil{return err}
	has:=func(rows []kernelrules.Rule,want kernelrules.Rule)bool{
		for _,r:=range rows{if r==want{return true}}
		return false
	}
	for _,r:=range j.BeforeLedger.IPv4{
		if r.Source==ip&&(!has(j.AfterLedger.IPv4,r)||!has(v4,r)){return fmt.Errorf("unchanged IPv4 override lost")}
	}
	found:=false
	for _,v:=range e.Preview.Before.RoutedIPv6{
		if v.IPv4!=ip{continue}
		for _,r:=range j.BeforeLedger.IPv6{
			if r.Mark==v.Mark{
				found=true
				if !has(j.AfterLedger.IPv6,r)||!has(v6,r){return fmt.Errorf("shared IPv6 rule lost")}
			}
		}
	}
	if !found{return fmt.Errorf("unchanged IPv6 rule not found")}
	return nil
}

func capabilitySimSuccessor(t *testing.T,j control.CapabilityJournal,change func(*routing.CapabilityInput))control.CapabilityJournal{
	t.Helper()
	old,err:=runtime.DecodeCapabilityRecord(j.After)
	if err!=nil{t.Fatal(err)}
	in:=old.Input
	in.Devices=append([]routing.CapabilityRequest(nil),in.Devices...)
	change(&in)
	_,raw,err:=runtime.PrepareCapabilityCommit(old,in,old.CommittedUnix+10,old.CommittedUnix+20)
	if err!=nil{t.Fatal(err)}
	next,err:=PrepareCapabilityJournal(j.After,raw)
	if err!=nil{t.Fatal(err)}
	return next
}
func TestCapabilitySimUnchangedVPNAtEverySwitchMutation(t *testing.T){
	down:=capabilityJournalFixtureScope(t,true)
	up:=capabilitySimSuccessor(t,down,func(in *routing.CapabilityInput){in.Devices[0].IPv6=routing.IPv6Forward;in.WAN6="ppp0"})
	join:=capabilitySimSuccessor(t,down,func(in *routing.CapabilityInput){in.Devices[0].Destination="wgc2";in.Devices[0].IPv6=routing.IPv6Forward})
	// An all-VPN committed record intentionally omits unused WAN
	// interfaces. Reintroduce the observed fixture's explicit WAN4.
	joined,err:=runtime.DecodeCapabilityRecord(join.After)
	if err!=nil||joined.Input.WAN4!=""{t.Fatal("expected canonical all-VPN state",err)}
	leave:=capabilitySimSuccessor(t,join,func(in *routing.CapabilityInput){in.Devices[0].Destination="wan";in.Devices[0].IPv6=routing.IPv6Contain;in.WAN4="ppp0"})
	for _,tc:=range []struct{name string;j control.CapabilityJournal}{{"degrade",down},{"restore",up},{"join_shared_mark",join},{"leave_shared_mark",leave}}{
		t.Run(tc.name,func(t *testing.T){
			j:=capabilityAdvancePhase(t,capabilityAdvanceGuarded(t,tc.j),"capability_apply")
			r,d,_:=capabilityReaderFixture(t,j,false)
			f:=&capabilityApplySim{capabilityKernelFake:capabilityKernelFixture(j,false,true,true),journal:r.Controller.Journal}
			checks:=0
			f.afterMutation=func()error{
				checks++
				return capabilitySimUnchanged(j,f.capabilityKernelFake,"192.0.2.11","02:00:00:00:00:11")
			}
			if err:=f.afterMutation();err!=nil{t.Fatal(err)}
			if err:=capabilitySimSwitch(context.Background(),r,f,d,true);err!=nil{t.Fatal(err)}
			if checks!=f.mutations+1{t.Fatal("not all mutation boundaries checked")}
			cur,err:=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
			d=capabilitySimFingerprint(t,r)
			next,err:=AdvanceCapabilityJournal(*cur,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_rollback"},cur.UpdatedUnix+1)
			if err!=nil{t.Fatal(err)}
			if err=capabilitySimSave(r,d,next);err!=nil{t.Fatal(err)}
			if err=capabilitySimSwitch(context.Background(),r,f,capabilitySimFingerprint(t,r),true);err!=nil{t.Fatal(err)}
			if checks!=f.mutations+1{t.Fatal("rollback mutation boundary missed")}
		})
	}
}

func TestCapabilitySimUnchangedInvariantDetectsSharedRuleLossAndMissingAttachment(t *testing.T){
	j:=capabilityAdvancePhase(t,capabilityAdvanceGuarded(t,capabilityJournalFixtureScope(t,true)),"capability_apply")
	for _,name:=range []string{"shared_rule","filter_gap","mark_gap"}{
		t.Run(name,func(t *testing.T){
			f:=capabilityKernelFixture(j,false,true,true)
			switch name{
			case "shared_rule":
				for _,r:=range j.BeforeLedger.IPv6{if r.Table=="wgc2"{f.raw[1]=strings.Replace(f.raw[1],capabilitySimRuleRow(r),"",1)}}
			case "filter_gap","mark_gap":
				i:=1;if name=="mark_gap"{i=2}
				c:=j.Firewall.Before[i]
				f.raw[i+2]=strings.Replace(f.raw[i+2],"-A "+c.Parent+" -j "+c.Name+"\n","",1)
			}
			if err:=capabilitySimUnchanged(j,f,"192.0.2.11","02:00:00:00:00:11");err==nil{t.Fatal("lost unaffected policy accepted")}
		})
	}
}
