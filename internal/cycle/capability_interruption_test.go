package cycle

import (
	"bytes"
	"fmt"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only crash model. The journal and committed files are real temporary
// files; the active kernel policy and guard effects are modeled separately.
// No command runner, native backend, or operational write path is used.
type capabilityCrashModel struct {
	j control.CapabilityJournal
	committedAfter,activeAfter bool
	g4,g6 runtime.CapabilityGuardState
	beforeSafe,afterSafe bool
	mixed bool
}

func newCapabilityCrashModel(j control.CapabilityJournal) capabilityCrashModel {
	return capabilityCrashModel{j:j,g4:runtime.CapabilityGuardDetached,g6:runtime.CapabilityGuardDetached,beforeSafe:true,afterSafe:true}
}
func (m *capabilityCrashModel) phase(t *testing.T,p string) {
	t.Helper()
	m.j=capabilityAdvancePhase(t,m.j,p)
}
func (m *capabilityCrashModel) receipt(t *testing.T,kind,name,status string) {
	t.Helper()
	m.j=capabilityAdvance(t,m.j,CapabilityJournalStep{Kind:kind,Name:name,Status:status})
}
func (m capabilityCrashModel) check(t *testing.T,name,want string) {
	t.Helper()
	t.Run(name,func(t *testing.T){
		r,d,o:=capabilityReaderFixture(t,m.j,m.committedAfter)
		e,err:=runtime.DecodeCapabilityTransition(m.j.Envelope)
		if err!=nil { t.Fatal(err) }
		f,l:=e.Preview.BeforeFirewall,m.j.BeforeLedger
		if m.activeAfter { f,l=e.Preview.TransitionFirewall,m.j.AfterLedger }
		o.Ledger=l
		o.Active=runtime.CapabilityActivePolicy{IPv4:f.FinalIPv4,IPv6:f.FinalIPv6,Mark6:f.IPv6Mark}
		if m.mixed { o.Active.Mark6=[][]string{{"foreign"}} }
		o.Guard4,o.Guard6=m.g4,m.g6
		o.BeforeSafe,o.AfterSafe=m.beforeSafe,m.afterSafe
		jBefore,err:=os.ReadFile(r.Controller.Journal.Path)
		if err!=nil { t.Fatal(err) }
		sBefore,err:=os.ReadFile(r.Committed.Path)
		if err!=nil { t.Fatal(err) }
		got,err:=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){return o,nil},o.ObservedUnix,10)
		if err!=nil||got.Advice!=want { t.Fatalf("got %+v / %v; want %s",got,err,want) }
		jAfter,err:=os.ReadFile(r.Controller.Journal.Path)
		if err!=nil||!bytes.Equal(jAfter,jBefore) { t.Fatal("journal modified",err) }
		sAfter,err:=os.ReadFile(r.Committed.Path)
		if err!=nil||!bytes.Equal(sAfter,sBefore) { t.Fatal("committed state modified",err) }
	})
}

func capabilityRecoveryJournalFixture(t *testing.T) control.CapabilityJournal {
	t.Helper()
	j:=capabilityJournalFixture(t)
	old,err:=runtime.DecodeCapabilityRecord(j.After)
	if err!=nil { t.Fatal(err) }
	in:=old.Input
	in.Devices=append([]routing.CapabilityRequest(nil),in.Devices...)
	in.Devices[0].IPv6=routing.IPv6Forward
	in.WAN6="ppp0"
	_,raw,err:=runtime.PrepareCapabilityCommit(old,in,130,140)
	if err!=nil { t.Fatal(err) }
	next,err:=PrepareCapabilityJournal(j.After,raw)
	if err!=nil { t.Fatal(err) }
	return next
}

func TestCapabilityCrashBoundariesBothDirections(t *testing.T) {
	for _,recovery:=range []bool{false,true} {
		t.Run(fmt.Sprintf("recovery_%t",recovery),func(t *testing.T){
			j:=capabilityJournalFixture(t)
			if recovery { j=capabilityRecoveryJournalFixture(t) }
			m:=newCapabilityCrashModel(j)
			m.check(t,"prepared","verify_detached_cancellation")
			for _,chain:=range append(append([]string(nil),j.Firewall.After.Final[0].Name,j.Firewall.After.Final[1].Name,j.Firewall.After.Final[2].Name),j.Firewall.After.Temporary[0].Name,j.Firewall.After.Temporary[1].Name) {
				m.receipt(t,"stage",chain,"started")
				m.check(t,"stage_"+chain+"_interrupted","hold_for_review")
				m.receipt(t,"stage",chain,"created_complete")
				m.check(t,"stage_"+chain+"_confirmed","verify_detached_cancellation")
			}
			m.phase(t,"capability_guard")
			m.check(t,"guard_phase","hold_for_review")
			for i,c:=range j.Firewall.After.Temporary {
				m.receipt(t,"guard",c.Name,"started")
				m.check(t,"guard_"+c.Name+"_before_effect","hold_for_review")
				if i==0 { m.g4=runtime.CapabilityGuardAttached } else { m.g6=runtime.CapabilityGuardAttached }
				m.check(t,"guard_"+c.Name+"_after_effect","hold_for_review")
				m.receipt(t,"guard",c.Name,"attached")
				want:="hold_for_review"
				if i==1 { want="verify_guarded_rollback" }
				m.check(t,"guard_"+c.Name+"_confirmed",want)
			}
			m.phase(t,"capability_apply")
			m.check(t,"apply_before_effect","verify_guarded_rollback")
			m.mixed=true
			m.check(t,"apply_mixed_policy","hold_for_review")
			m.mixed=false
			m.activeAfter=true
			m.check(t,"apply_after_effect","verify_guarded_rollback")
			m.phase(t,"capability_verify")
			m.check(t,"verify","verify_guarded_rollback")
			m.phase(t,"capability_persist")
			m.check(t,"persist_before_effect","verify_persist_retry")
			m.committedAfter=true
			m.check(t,"persist_after_effect","verify_after_release")
			m.afterSafe=false
			m.check(t,"persist_after_effect_unsafe","hold_for_review")
			m.afterSafe=true
			m.phase(t,"capability_release_after")
			for i,c:=range j.Firewall.After.Temporary {
				m.receipt(t,"release",c.Name,"started")
				m.check(t,"release_"+c.Name+"_before_effect","verify_after_release")
				if i==0 { m.g4=runtime.CapabilityGuardDetached } else { m.g6=runtime.CapabilityGuardDetached }
				m.check(t,"release_"+c.Name+"_after_effect","verify_after_release")
				m.receipt(t,"release",c.Name,"detached")
				m.check(t,"release_"+c.Name+"_confirmed","verify_after_release")
			}
			m.phase(t,"capability_cleanup_after")
			m.check(t,"cleanup","verify_after_cleanup")
		})
	}
}

func TestCapabilityCrashRollbackAndUncertainStage(t *testing.T) {
	for _,recovery:=range []bool{false,true} {
		t.Run(fmt.Sprintf("recovery_%t",recovery),func(t *testing.T){
			j:=capabilityJournalFixture(t)
			if recovery { j=capabilityRecoveryJournalFixture(t) }
			m:=newCapabilityCrashModel(j)
			name:=j.Firewall.After.Final[0].Name
			m.receipt(t,"stage",name,"started")
			m.receipt(t,"stage",name,"uncertain")
			m.check(t,"uncertain_stage","hold_for_review")
			m=newCapabilityCrashModel(capabilityAdvanceGuarded(t,j))
			m.g4,m.g6=runtime.CapabilityGuardAttached,runtime.CapabilityGuardAttached
			m.phase(t,"capability_apply")
			m.activeAfter=true
			m.phase(t,"capability_rollback")
			m.check(t,"rollback_before_effect","verify_guarded_rollback")
			m.beforeSafe=false
			m.check(t,"rollback_unsafe_prior","hold_for_review")
			m.activeAfter=false
			m.check(t,"rollback_restored_but_unsafe","hold_for_review")
			m.beforeSafe=true
			m.check(t,"rollback_restored_and_safe","verify_before_release")
			m.phase(t,"capability_release_before")
			for i,c:=range j.Firewall.After.Temporary {
				m.receipt(t,"release",c.Name,"started")
				m.check(t,"rollback_release_"+c.Name+"_before_effect","verify_before_release")
				if i==0 { m.g4=runtime.CapabilityGuardDetached } else { m.g6=runtime.CapabilityGuardDetached }
				m.check(t,"rollback_release_"+c.Name+"_after_effect","verify_before_release")
				m.receipt(t,"release",c.Name,"detached")
			}
			m.phase(t,"capability_cleanup_before")
			m.check(t,"rollback_cleanup","verify_before_cleanup")
		})
	}
}
