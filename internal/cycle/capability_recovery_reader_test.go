package cycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func capabilityReaderFixture(t *testing.T,j control.CapabilityJournal,after bool) (CapabilityRecoveryReader,string,runtime.CapabilityRecoveryObservation) {
	t.Helper()
	dir:=t.TempDir()
	// Match the private operational store contract independent of the
	// testing package directory mode and runner umask.
	if err:=os.Chmod(dir,0700);err!=nil{t.Fatal(err)}
	r:=CapabilityRecoveryReader{Controller:control.Controller{LockPath:filepath.Join(dir,"lock"),Journal:control.Store{Path:filepath.Join(dir,"transaction.json")}},
		Committed:runtime.Store{Path:filepath.Join(dir,"committed.json")}}
	raw,err:=control.EncodeCapabilityJournal(j)
	if err!=nil { t.Fatal(err) }
	if err=os.WriteFile(r.Controller.Journal.Path,raw,0600);err!=nil { t.Fatal(err) }
	state:=[]byte(j.After)
	if !after {
		state=j.Before
		var header struct{Schema int}
		if err=json.Unmarshal(j.Before,&header);err!=nil { t.Fatal(err) }
		if header.Schema==runtime.Schema {
			var buf bytes.Buffer
			if err=json.Indent(&buf,j.Before,"","  ");err!=nil { t.Fatal(err) }
			state=append(buf.Bytes(),'\n')
		}
	}
	if err=os.WriteFile(r.Committed.Path,state,0600);err!=nil { t.Fatal(err) }
	d,err:=control.CapabilityJournalFingerprint(j)
	if err!=nil { t.Fatal(err) }
	e,err:=runtime.DecodeCapabilityTransition(j.Envelope)
	if err!=nil { t.Fatal(err) }
	f:=e.Preview.BeforeFirewall
	l:=j.BeforeLedger
	if after { f=e.Preview.TransitionFirewall;l=j.AfterLedger }
	o:=runtime.CapabilityRecoveryObservation{BootID:j.Identity.BootID,IntentFingerprint:e.Request.Binding.IntentFingerprint,
		ProfileFingerprint:e.Request.Binding.ProfileFingerprint,ObservedUnix:j.UpdatedUnix+1,AuditComplete:true,
		BeforeSafe:true,AfterSafe:true,Guard4:runtime.CapabilityGuardDetached,Guard6:runtime.CapabilityGuardDetached,
		Ledger:l,Active:runtime.CapabilityActivePolicy{IPv4:f.FinalIPv4,IPv6:f.FinalIPv6,Mark6:f.IPv6Mark}}
	return r,d,o
}

func TestCapabilityRecoveryReaderExactSideAndSharedLock(t *testing.T) {
	j:=capabilityJournalFixture(t)
	r,d,o:=capabilityReaderFixture(t,j,false)
	got,err:=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){
		l,e:=runlock.Acquire(r.Controller.LockPath)
		if l!=nil { _=l.Release() }
		if !errors.Is(e,runlock.ErrBusy) { t.Fatalf("shared lock not held: %v",e) }
		return o,nil
	},o.ObservedUnix,10)
	if err!=nil||got.Advice!="verify_detached_cancellation" { t.Fatalf("%+v / %v",got,err) }
	j=capabilityAdvanceGuarded(t,j)
	for _,phase:=range []string{"capability_apply","capability_verify","capability_persist"} { j=capabilityAdvancePhase(t,j,phase) }
	r,d,o=capabilityReaderFixture(t,j,true)
	o.Guard4,o.Guard6=runtime.CapabilityGuardAttached,runtime.CapabilityGuardAttached
	got,err=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){return o,nil},o.ObservedUnix,10)
	if err!=nil||got.Advice!="verify_after_release" { t.Fatalf("%+v / %v",got,err) }
}

func TestCapabilityRecoveryReaderRefusesChangedEvidence(t *testing.T) {
	for _,name:=range []string{"fingerprint","unknown_state","state_changed","journal_changed","guard","stale","busy","audit_error"} {
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			r,d,o:=capabilityReaderFixture(t,j,false)
			switch name {
			case "fingerprint":d="wrong"
			case "unknown_state":
				if err:=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);err!=nil { t.Fatal(err) }
			case "guard":o.Guard4=runtime.CapabilityGuardAttached
			case "stale":o.ObservedUnix=j.UpdatedUnix-1
			case "busy":
				l,err:=runlock.Acquire(r.Controller.LockPath)
				if err!=nil { t.Fatal(err) };defer l.Release()
			}
			got,err:=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){
				switch name {
				case "state_changed":
					if e:=os.WriteFile(r.Committed.Path,j.After,0600);e!=nil { t.Fatal(e) }
				case "journal_changed":
					j.UpdatedUnix++
					raw,e:=control.EncodeCapabilityJournal(j);if e!=nil { t.Fatal(e) }
					if e=os.WriteFile(r.Controller.Journal.Path,raw,0600);e!=nil { t.Fatal(e) }
				case "audit_error":return o,errors.New("audit unavailable")
				}
				return o,nil
			},j.UpdatedUnix+5,10)
			if err==nil||got.Advice!="" { t.Fatalf("unexpected assessment %+v / %v",got,err) }
		})
	}
}
func TestCapabilityRecoveryReaderIndependentAuditStillRequired(t *testing.T) {
	j:=capabilityJournalFixture(t)
	r,d,o:=capabilityReaderFixture(t,j,false)
	for _,name:=range []string{"audit","boot","intent","profile","safety","age"} {
		t.Run(name,func(t *testing.T){
			v:=o
			now:=v.ObservedUnix
			switch name {
			case "audit":v.AuditComplete=false
			case "boot":v.BootID=""
			case "intent":v.IntentFingerprint=""
			case "profile":v.ProfileFingerprint=""
			case "safety":v.BeforeSafe=false
			case "age":now+=11
			}
			got,err:=r.Observe(d,func()(runtime.CapabilityRecoveryObservation,error){return v,nil},now,10)
			if err!=nil||got.Advice!="hold_for_review" { t.Fatalf("%+v / %v",got,err) }
		})
	}
}
