package cycle

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func capabilityJournalFixture(t *testing.T) control.CapabilityJournal {
	t.Helper()
	return capabilityJournalFixtureScope(t,false)
}
func capabilityJournalFixtureScope(t *testing.T,mixed bool) control.CapabilityJournal {
	t.Helper()
	ip,mac:="192.0.2.10","02:00:00:00:00:10"
	devices:=[]routing.DevicePlan{
		{IP:ip,MAC:mac,Base:"wgc1",IPv4Target:"wan",IPv6Target:"wan",Decision:decision.AdaptiveResult{Destination:"wan",Verified:true}},
	}
	preferred:=map[string]string{ip:"wgc1"}
	assignments:=[]routing.Assignment{{IP:ip,MAC:mac,Destination:"wan"}}
	decisions:=map[string]decision.AdaptiveState{ip:{}}
	if mixed{
		ip2,mac2:="192.0.2.11","02:00:00:00:00:11"
		devices=append(devices,routing.DevicePlan{IP:ip2,MAC:mac2,Base:"wgc2",IPv4Target:"wgc2",IPv6Target:"wgc2",Decision:decision.AdaptiveResult{Destination:"wgc2",Verified:true}})
		preferred[ip2]="wgc2"
		assignments=append(assignments,routing.Assignment{IP:ip2,MAC:mac2,Destination:"wgc2"})
		decisions[ip2]=decision.AdaptiveState{}
	}
	p,err:=routing.Project(routing.Plan{Devices:devices},"ppp0","ppp0")
	if err!=nil { t.Fatal(err) }
	l,err:=kernelrules.Build(p,kernelrules.Ledger{})
	if err!=nil { t.Fatal(err) }
	lan:=firewall.LAN{Interface:"br0",Local6:[]string{"2001:db8:1::/64"}}
	fw,err:=firewall.Build(p,p,lan,"A")
	if err!=nil { t.Fatal(err) }
	old:=runtime.Record{Schema:runtime.Schema,BootID:"12345678-1234-1234-1234-123456789abc",
		IntentFingerprint:strings.Repeat("a",64),Profile:"balanced",ProfileFingerprint:strings.Repeat("b",64),
		CommittedUnix:100,LastSampleUnix:90,Preferred:preferred,Projection:p,LAN:lan,
		Kernel:kernelbackend.State{Slot:"A",Ledger:l,Chains:fw.Final,Assignments:assignments},
		Decisions:decisions}
	in,err:=runtime.LegacyCapabilityInput(old)
	if err!=nil { t.Fatal(err) }
	in.Devices[0].IPv6=routing.IPv6Contain
	in.WAN6=""
	_,envelope,err:=runtime.PrepareCapabilityCommitFromLegacy(old,in,110,120)
	if err!=nil { t.Fatal(err) }
	before,err:=json.Marshal(old)
	if err!=nil { t.Fatal(err) }
	j,err:=PrepareCapabilityJournal(before,envelope)
	if err!=nil { t.Fatal(err) }
	return j
}

func capabilityJournalStageAll(j *control.CapabilityJournal) {
	for _,c:=range append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...) {
		j.Stages=append(j.Stages,control.StageEvidence{Name:c.Name,Status:"created_complete"})
	}
}
func capabilityJournalGuardAll(j *control.CapabilityJournal) {
	for _,c:=range j.Firewall.After.Temporary { j.Guards=append(j.Guards,control.StageEvidence{Name:c.Name,Status:"attached"}) }
}

func TestCapabilityJournalTypedReconstructionAndRecovery(t *testing.T) {
	j:=capabilityJournalFixture(t)
	raw,err:=control.EncodeCapabilityJournal(j)
	if err!=nil { t.Fatal(err) }
	decoded,err:=control.DecodeCapabilityJournal(raw)
	if err!=nil { t.Fatal(err) }
	if err=ValidateCapabilityJournal(decoded);err!=nil { t.Fatal(err) }
	next,err:=runtime.DecodeCapabilityRecord(j.After)
	if err!=nil { t.Fatal(err) }
	in:=next.Input
	in.Devices=append([]routing.CapabilityRequest(nil),in.Devices...)
	in.Devices[0].IPv6=routing.IPv6Forward
	in.WAN6="ppp0"
	_,envelope,err:=runtime.PrepareCapabilityCommit(next,in,130,140)
	if err!=nil { t.Fatal(err) }
	recovery,err:=PrepareCapabilityJournal(j.After,envelope)
	if err!=nil { t.Fatal(err) }
	if err=ValidateCapabilityJournal(recovery);err!=nil { t.Fatal(err) }
	if recovery.Identity.BeforeDigest!=j.Identity.AfterDigest||recovery.Firewall.After.Slot!="A" { t.Fatal("successor binding lost") }
}

func TestCapabilityJournalOrderedReceiptPhases(t *testing.T) {
	for _,tc:=range []struct{phase string; stages,guards,releases bool; valid bool}{
		{"capability_prepare",false,false,false,true},
		{"capability_prepare",true,true,false,false},
		{"capability_guard",false,false,false,false},
		{"capability_guard",true,false,false,true},
		{"capability_apply",true,false,false,false},
		{"capability_apply",true,true,false,true},
		{"capability_verify",true,true,false,true},
		{"capability_persist",true,true,true,false},
		{"capability_rollback",true,true,false,true},
		{"capability_release_after",true,true,false,true},
		{"capability_release_before",true,true,true,true},
		{"capability_cleanup_after",true,true,false,false},
		{"capability_cleanup_after",true,true,true,true},
		{"capability_cleanup_before",true,true,true,true},
		{"forward_release",true,true,true,false},
	} {
		t.Run(fmt.Sprintf("%s_%t_%t_%t",tc.phase,tc.stages,tc.guards,tc.releases),func(t *testing.T){
			j:=capabilityJournalFixture(t);j.Phase=tc.phase
			if tc.stages { capabilityJournalStageAll(&j) }
			if tc.guards { capabilityJournalGuardAll(&j) }
			if tc.releases { for _,c:=range j.Firewall.After.Temporary { j.Releases=append(j.Releases,control.StageEvidence{Name:c.Name,Status:"detached"}) } }
			if err:=ValidateCapabilityJournal(j);(err==nil)!=tc.valid { t.Fatalf("phase validity: %v",err) }
		})
	}
	j:=capabilityJournalFixture(t)
	capabilityJournalStageAll(&j)
	j.Phase="capability_guard"
	j.Guards=[]control.StageEvidence{{Name:"NX6TX",Status:"started"}}
	if ValidateCapabilityJournal(j)==nil { t.Fatal("out of order guard accepted") }
	j.Guards=[]control.StageEvidence{{Name:"NX4TX",Status:"started"},{Name:"NX6TX",Status:"attached"}}
	if ValidateCapabilityJournal(j)==nil { t.Fatal("advanced unconfirmed guard") }
}

func TestCapabilityJournalTamperAndSharedPathRefusal(t *testing.T) {
	for _,name:=range []string{"digest","guard_body","affected","prior_ledger","after_rehashed","time"} {
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			switch name {
			case "digest":j.EnvelopeDigest=""
			case "guard_body":j.Firewall.After.Temporary[1].Rules=nil
			case "affected":j.Firewall.After.AffectedMACs[0]="02:00:00:00:00:FF"
			case "prior_ledger":j.BeforeLedger.IPv6=nil
			case "after_rehashed":
				r,err:=runtime.DecodeCapabilityRecord(j.After)
				if err!=nil { t.Fatal(err) }
				r.CommittedUnix++
				j.After,err=runtime.EncodeCapabilityRecord(r)
				if err!=nil { t.Fatal(err) }
				j.Identity.AfterDigest=fmt.Sprintf("%x",sha256.Sum256(j.After))
			case "time":j.UpdatedUnix--
			}
			if ValidateCapabilityJournal(j)==nil { t.Fatal("tamper accepted") }
		})
	}
	j:=capabilityJournalFixture(t)
	raw,err:=control.EncodeCapabilityJournal(j)
	if err!=nil { t.Fatal(err) }
	s:=control.Store{Path:filepath.Join(t.TempDir(),"private","transaction.json")}
	if err=os.MkdirAll(filepath.Dir(s.Path),0700);err!=nil { t.Fatal(err) }
	if err=os.WriteFile(s.Path,raw,0600);err!=nil { t.Fatal(err) }
	loaded,err:=s.LoadCapability()
	if err!=nil||loaded==nil { t.Fatalf("%+v / %v",loaded,err) }
	if err=ValidateCapabilityJournal(*loaded);err!=nil { t.Fatal(err) }
	if _,err=s.Load();err==nil { t.Fatal("legacy admitted capability journal") }
	if err=s.Save(control.Record{Schema:control.Schema,Phase:"begin",Transition:routing.Transition{IntentFingerprint:"fixture"}});err==nil { t.Fatal("legacy replaced journal") }
	got,err:=os.ReadFile(s.Path)
	if err!=nil||!bytes.Equal(got,raw) { t.Fatal("journal evidence changed",err) }
}
