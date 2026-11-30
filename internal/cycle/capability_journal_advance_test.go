package cycle

import (
	"reflect"
	"testing"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
)

func capabilityAdvance(t *testing.T,j control.CapabilityJournal,s CapabilityJournalStep) control.CapabilityJournal {
	t.Helper()
	d,err:=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	next,err:=AdvanceCapabilityJournal(j,d,s,j.UpdatedUnix+1)
	if err!=nil { t.Fatalf("%+v: %v",s,err) }
	return next
}
func capabilityAdvancePhase(t *testing.T,j control.CapabilityJournal,phase string) control.CapabilityJournal {
	t.Helper()
	return capabilityAdvance(t,j,CapabilityJournalStep{Kind:"phase",Phase:phase})
}
func capabilityAdvancePair(t *testing.T,j control.CapabilityJournal,kind,name,done string) control.CapabilityJournal {
	t.Helper()
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:kind,Name:name,Status:"started"})
	return capabilityAdvance(t,j,CapabilityJournalStep{Kind:kind,Name:name,Status:done})
}
func capabilityAdvanceGuarded(t *testing.T,j control.CapabilityJournal) control.CapabilityJournal {
	t.Helper()
	for _,c:=range j.Firewall.After.Final { j=capabilityAdvancePair(t,j,"stage",c.Name,"created_complete") }
	for _,c:=range j.Firewall.After.Temporary { j=capabilityAdvancePair(t,j,"stage",c.Name,"created_complete") }
	j=capabilityAdvancePhase(t,j,"capability_guard")
	for _,c:=range j.Firewall.After.Temporary { j=capabilityAdvancePair(t,j,"guard",c.Name,"attached") }
	return j
}
func TestCapabilityJournalAdvanceForwardAndRollback(t *testing.T) {
	for _,rollback:=range []bool{false,true} {
		initial:=capabilityJournalFixture(t)
		j:=capabilityAdvanceGuarded(t,initial)
		j=capabilityAdvancePhase(t,j,"capability_apply")
		side:="after"
		if rollback {
			j=capabilityAdvancePhase(t,j,"capability_rollback")
			side="before"
		}else{
			j=capabilityAdvancePhase(t,j,"capability_verify")
			j=capabilityAdvancePhase(t,j,"capability_persist")
		}
		j=capabilityAdvancePhase(t,j,"capability_release_"+side)
		for _,c:=range j.Firewall.After.Temporary { j=capabilityAdvancePair(t,j,"release",c.Name,"detached") }
		j=capabilityAdvancePhase(t,j,"capability_cleanup_"+side)
		if len(initial.Stages)!=0||len(initial.Guards)!=0||len(initial.Releases)!=0||
			j.Identity!=initial.Identity||!reflect.DeepEqual(j.Firewall,initial.Firewall)||
			!reflect.DeepEqual(j.Before,initial.Before)||!reflect.DeepEqual(j.After,initial.After) {
			t.Fatal("immutable proposal changed")
		}
	}
}
func TestCapabilityJournalAdvanceRefusesInvalidReceipts(t *testing.T) {
	j:=capabilityJournalFixture(t)
	reject:=func(current control.CapabilityJournal,s CapabilityJournalStep,digest string,now int64){
		t.Helper()
		next,err:=AdvanceCapabilityJournal(current,digest,s,now)
		if err==nil||!reflect.DeepEqual(next,control.CapabilityJournal{}) { t.Fatalf("accepted %+v",s) }
	}
	d,err:=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	name:=j.Firewall.After.Final[0].Name
	start:=CapabilityJournalStep{Kind:"stage",Name:name,Status:"started"}
	reject(j,start,"",j.UpdatedUnix)
	reject(j,start,d,j.UpdatedUnix-1)
	reject(j,CapabilityJournalStep{Kind:"phase",Phase:"capability_guard"},d,j.UpdatedUnix)
	reject(j,CapabilityJournalStep{Kind:"stage",Name:name,Status:"created_complete"},d,j.UpdatedUnix)
	j=capabilityAdvance(t,j,start)
	reject(j,start,d,j.UpdatedUnix)
	d,err=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	reject(j,start,d,j.UpdatedUnix)
	j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"stage",Name:name,Status:"uncertain"})
	d,err=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	reject(j,CapabilityJournalStep{Kind:"stage",Name:name,Status:"created_complete"},d,j.UpdatedUnix)
	reject(j,CapabilityJournalStep{Kind:"stage",Name:j.Firewall.After.Final[1].Name,Status:"started"},d,j.UpdatedUnix)
}
func TestCapabilityJournalAdvanceRefusesWrongSideAfterPersist(t *testing.T) {
	j:=capabilityAdvanceGuarded(t,capabilityJournalFixture(t))
	for _,phase:=range []string{"capability_apply","capability_verify","capability_persist"} { j=capabilityAdvancePhase(t,j,phase) }
	d,err:=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	for _,phase:=range []string{"capability_rollback","capability_release_before","capability_cleanup_after","capability_persist"} {
		if _,err=AdvanceCapabilityJournal(j,d,CapabilityJournalStep{Kind:"phase",Phase:phase},j.UpdatedUnix);err==nil { t.Fatalf("accepted invalid phase %s",phase) }
	}
}
