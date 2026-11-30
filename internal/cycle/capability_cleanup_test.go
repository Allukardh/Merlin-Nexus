package cycle

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

func capabilityCleanupFixture(t *testing.T,rollback,recovery bool)control.CapabilityJournal{
	t.Helper()
	j:=capabilityJournalFixture(t)
	if recovery{j=capabilityRecoveryJournalFixture(t)}
	j=capabilityAdvanceGuarded(t,j)
	j=capabilityAdvancePhase(t,j,"capability_apply")
	side:="after"
	if rollback{
		side="before"
		j=capabilityAdvancePhase(t,j,"capability_rollback")
	}else{
		j=capabilityAdvancePhase(t,j,"capability_verify")
		j=capabilityAdvancePhase(t,j,"capability_persist")
	}
	j=capabilityAdvancePhase(t,j,"capability_release_"+side)
	for _,c:=range j.Firewall.After.Temporary{j=capabilityAdvancePair(t,j,"release",c.Name,"detached")}
	return capabilityAdvancePhase(t,j,"capability_cleanup_"+side)
}
func capabilityRetiredChains(j control.CapabilityJournal)[]firewall.Chain{
	v:=j.Firewall.Before
	if j.Phase=="capability_cleanup_before"{v=j.Firewall.After.Final}
	return append(append([]firewall.Chain(nil),v...),j.Firewall.After.Temporary...)
}
func capabilityRemoveFixtureChain(f *capabilityKernelFake,c firewall.Chain,exists bool,prefix int){
	k:=2
	if c.Binary=="ip6tables"{k=3;if c.Table=="mangle"{k=4}}
	var rows []string
	for _,line:=range strings.Split(f.raw[k],"\n"){
		if line=="-N "+c.Name||strings.HasPrefix(line,"-A "+c.Name+" "){continue}
		rows=append(rows,line)
	}
	if exists{
		rows=append(rows,"-N "+c.Name)
		for _,r:=range c.Rules[:prefix]{rows=append(rows,"-A "+c.Name+" "+strings.Join(r," "))}
	}
	f.raw[k]=strings.Join(rows,"\n")
}
func TestCapabilityCleanupReceiptsAndKernelInterruption(t *testing.T){
	for _,rollback:=range []bool{false,true}{
		for _,recovery:=range []bool{false,true}{
			t.Run(fmt.Sprintf("rollback_%t_recovery_%t",rollback,recovery),func(t *testing.T){
				j:=capabilityCleanupFixture(t,rollback,recovery)
				f:=capabilityKernelFixture(j,!rollback,false,false)
				chains:=capabilityRetiredChains(j)
				check:=func(i int,exists bool,prefix int){
					t.Helper()
					o,err:=InspectCapabilityKernel(context.Background(),f,j)
					if err!=nil||len(o.Cleanup)!=5{t.Fatalf("cleanup observation %+v / %v",o,err)}
					if v:=o.Cleanup[i];v.Name!=chains[i].Name||v.Exists!=exists||v.PrefixLength!=prefix{t.Fatalf("unexpected cleanup observation %+v",v)}
				}
				for i,c:=range chains{
					check(i,true,len(c.Rules))
					j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"started"})
					check(i,true,len(c.Rules))
					for n:=len(c.Rules)-1;n>=0;n--{
						capabilityRemoveFixtureChain(f,c,true,n)
						check(i,true,n)
					}
					capabilityRemoveFixtureChain(f,c,false,0)
					check(i,false,0)
					j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"deleted"})
					check(i,false,0)
				}
				raw,err:=control.EncodeCapabilityJournal(j);if err!=nil{t.Fatal(err)}
				v,err:=control.DecodeCapabilityJournal(raw)
				if err!=nil||ValidateCapabilityJournal(v)!=nil||!reflect.DeepEqual(v,j){t.Fatalf("cleanup journal roundtrip: %v",err)}
			})
		}
	}
}
func TestCapabilityCleanupRejectsUnrecordedOrContradictoryEffects(t *testing.T){
	for _,name:=range []string{"unrecorded","confirmed_recreated","foreign_body","attached","active_missing","later_missing"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityCleanupFixture(t,false,false)
			f:=capabilityKernelFixture(j,true,false,false)
			c:=j.Firewall.Before[0]
			if name!="unrecorded"{
				j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"started"})
			}
			switch name{
			case "unrecorded":capabilityRemoveFixtureChain(f,c,false,0)
			case "confirmed_recreated":j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"deleted"})
			case "foreign_body":f.raw[2]+="-A "+c.Name+" -j ACCEPT\n"
			case "attached":f.raw[2]+="-A FORWARD -j "+c.Name+"\n"
			case "active_missing":capabilityRemoveFixtureChain(f,j.Firewall.After.Final[0],false,0)
			case "later_missing":capabilityRemoveFixtureChain(f,j.Firewall.Before[1],false,0)
			}
			if _,err:=InspectCapabilityKernel(context.Background(),f,j);err==nil{t.Fatal("invalid cleanup accepted")}
		})
	}
}
func TestCapabilityCleanupOrderedScopeAndPhase(t *testing.T){
	j:=capabilityCleanupFixture(t,true,false)
	c:=j.Firewall.After.Final[0].Name
	reject:=func(s CapabilityJournalStep){
		t.Helper()
		d,err:=control.CapabilityJournalFingerprint(j);if err!=nil{t.Fatal(err)}
		if _,err=AdvanceCapabilityJournal(j,d,s,j.UpdatedUnix+1);err==nil{t.Fatalf("accepted %+v",s)}
	}
	reject(CapabilityJournalStep{Kind:"cleanup",Name:j.Firewall.Before[0].Name,Status:"started"})
	reject(CapabilityJournalStep{Kind:"cleanup",Name:j.Firewall.After.Final[1].Name,Status:"started"})
	reject(CapabilityJournalStep{Kind:"cleanup",Name:c,Status:"deleted"})
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c,Status:"started"})
	reject(CapabilityJournalStep{Kind:"cleanup",Name:j.Firewall.After.Final[1].Name,Status:"started"})
	reject(CapabilityJournalStep{Kind:"phase",Phase:"capability_prepare"})
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c,Status:"deleted"})
	reject(CapabilityJournalStep{Kind:"cleanup",Name:c,Status:"started"})
	j.Phase="capability_release_before"
	if ValidateCapabilityJournal(j)==nil{t.Fatal("cleanup receipt outside cleanup accepted")}
}

func TestCapabilityCleanupMixedMarkPrefixRemainsOwned(t *testing.T){
	j:=capabilityAdvanceGuarded(t,capabilityJournalFixtureScope(t,true))
	for _,phase:=range []string{"capability_apply","capability_verify","capability_persist","capability_release_after"}{j=capabilityAdvancePhase(t,j,phase)}
	for _,c:=range j.Firewall.After.Temporary{j=capabilityAdvancePair(t,j,"release",c.Name,"detached")}
	j=capabilityAdvancePhase(t,j,"capability_cleanup_after")
	f:=capabilityKernelFixture(j,true,false,false)
	for _,c:=range j.Firewall.Before[:2]{
		j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"started"})
		capabilityRemoveFixtureChain(f,c,false,0)
		j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"deleted"})
	}
	c:=j.Firewall.Before[2]
	if len(c.Rules)<2{t.Fatal("fixture needs multiple mark rules")}
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"cleanup",Name:c.Name,Status:"started"})
	capabilityRemoveFixtureChain(f,c,true,1)
	o,err:=InspectCapabilityKernel(context.Background(),f,j)
	if err!=nil||len(o.Cleanup)!=5||o.Cleanup[2].PrefixLength!=1{t.Fatalf("exact mark prefix refused: %+v / %v",o,err)}
	f.raw[4]+="-A PREROUTING -j MARK --set-xmark 0x10000/0xf0000\n"
	if _,err=InspectCapabilityKernel(context.Background(),f,j);err==nil{t.Fatal("native mark collision accepted")}
}
