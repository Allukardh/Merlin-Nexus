package runtime

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

func capabilityRecoveryFixture(t *testing.T) ([]byte,CapabilityTransitionEnvelope,CapabilityRecoveryObservation) {
	t.Helper()
	raw,err:=EncodeCapabilityTransition(capabilityTransitionFixture(t))
	if err!=nil { t.Fatal(err) }
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil { t.Fatal(err) }
	id:=e.Request.Binding
	o:=CapabilityRecoveryObservation{EnvelopeDigest:fmt.Sprintf("%x",sha256.Sum256(raw)),
		BootID:id.BootID,IntentFingerprint:id.IntentFingerprint,ProfileFingerprint:id.ProfileFingerprint,
		ExpectedAfterDigest:strings.Repeat("d",64),CommittedDigest:id.BeforeDigest,
		ObservedUnix:125,AuditComplete:true,BeforeSafe:true,AfterSafe:true,
		Guard4:CapabilityGuardAttached,Guard6:CapabilityGuardAttached}
	setCapabilityObservedSide(&o,e,false)
	return raw,e,o
}

func setCapabilityObservedSide(o *CapabilityRecoveryObservation,e CapabilityTransitionEnvelope,after bool) {
	l,f:=e.Preview.BeforeLedger,e.Preview.BeforeFirewall
	if after { l,f=e.Preview.AfterLedger,e.Preview.TransitionFirewall }
	o.Ledger=kernelrules.Ledger{IPv4:l.IPv4,IPv6:l.IPv6}
	o.Active=CapabilityActivePolicy{f.FinalIPv4,f.FinalIPv6,f.IPv6Mark}
}

func TestCapabilityRecoveryPhaseMatrix(t *testing.T) {
	for _,tc:=range []struct{
		name string
		phase CapabilityRecoveryPhase
		committedAfter,activeAfter bool
		g4,g6 CapabilityGuardState
		want string
	}{
		{"prepared",CapabilityPrepared,false,false,CapabilityGuardDetached,CapabilityGuardDetached,"verify_detached_cancellation"},
		{"partial_guard",CapabilityGuarded,false,false,CapabilityGuardAttached,CapabilityGuardDetached,"hold_for_review"},
		{"guarded",CapabilityGuarded,false,false,CapabilityGuardAttached,CapabilityGuardAttached,"verify_guarded_rollback"},
		{"premature_active_policy",CapabilityGuarded,false,true,CapabilityGuardAttached,CapabilityGuardAttached,"hold_for_review"},
		{"applying",CapabilityApplying,false,true,CapabilityGuardAttached,CapabilityGuardAttached,"verify_guarded_rollback"},
		{"early_commit",CapabilityApplying,true,true,CapabilityGuardAttached,CapabilityGuardAttached,"hold_for_review"},
		{"persist_before",CapabilityPersisting,false,true,CapabilityGuardAttached,CapabilityGuardAttached,"verify_persist_retry"},
		{"persist_after",CapabilityPersisting,true,true,CapabilityGuardAttached,CapabilityGuardAttached,"verify_after_release"},
		{"persist_partial",CapabilityPersisting,true,true,CapabilityGuardAttached,CapabilityGuardDetached,"hold_for_review"},
		{"rollback",CapabilityRollback,false,true,CapabilityGuardAttached,CapabilityGuardAttached,"verify_guarded_rollback"},
		{"rollback_restored",CapabilityRollback,false,false,CapabilityGuardAttached,CapabilityGuardAttached,"verify_before_release"},
		{"rollback_after_commit",CapabilityRollback,true,false,CapabilityGuardAttached,CapabilityGuardAttached,"hold_for_review"},
		{"release_after",CapabilityReleaseAfter,true,true,CapabilityGuardDetached,CapabilityGuardAttached,"verify_after_release"},
		{"release_before",CapabilityReleaseBefore,false,false,CapabilityGuardAttached,CapabilityGuardDetached,"verify_before_release"},
		{"wrong_active_side",CapabilityReleaseAfter,true,false,CapabilityGuardAttached,CapabilityGuardAttached,"hold_for_review"},
		{"cleanup_after",CapabilityCleanupAfter,true,true,CapabilityGuardDetached,CapabilityGuardDetached,"verify_after_cleanup"},
		{"cleanup_before",CapabilityCleanupBefore,false,false,CapabilityGuardDetached,CapabilityGuardDetached,"verify_before_cleanup"},
		{"cleanup_guard_attached",CapabilityCleanupAfter,true,true,CapabilityGuardAttached,CapabilityGuardDetached,"hold_for_review"},
	} {
		t.Run(tc.name,func(t *testing.T){
			raw,e,o:=capabilityRecoveryFixture(t)
			o.Phase,o.Guard4,o.Guard6=tc.phase,tc.g4,tc.g6
			if tc.committedAfter { o.CommittedDigest=o.ExpectedAfterDigest }
			setCapabilityObservedSide(&o,e,tc.activeAfter)
			got:=AssessCapabilityRecovery(raw,o,130,10)
			if got.Advice!=tc.want { t.Fatalf("got %+v want %s",got,tc.want) }
		})
	}
}

func TestCapabilityRecoveryRefusesAmbiguity(t *testing.T) {
	for _,name:=range []string{"envelope","boot","intent","profile","digest","same_digest","unknown_commit","stale","future","preparation","audit","unknown_guard","mixed_rules","mixed_filter","unsafe_after","unsafe_before","phase","zero_age"} {
		t.Run(name,func(t *testing.T){
			raw,e,o:=capabilityRecoveryFixture(t)
			o.Phase=CapabilityPersisting
			o.CommittedDigest=o.ExpectedAfterDigest
			setCapabilityObservedSide(&o,e,true)
			now,age:=int64(130),int64(10)
			switch name {
			case "envelope":o.EnvelopeDigest=""
			case "boot":o.BootID=other
			case "intent":o.IntentFingerprint=""
			case "profile":o.ProfileFingerprint=""
			case "digest":o.ExpectedAfterDigest=""
			case "same_digest":o.ExpectedAfterDigest=e.Request.Binding.BeforeDigest
			case "unknown_commit":o.CommittedDigest=strings.Repeat("e",64)
			case "stale":now=140
			case "future":now=124
			case "preparation":o.ObservedUnix=119
			case "audit":o.AuditComplete=false
			case "unknown_guard":o.Guard6=""
			case "mixed_rules":o.Ledger.IPv6=nil
			case "mixed_filter":o.Active.IPv6=nil
			case "unsafe_after":o.AfterSafe=false
			case "unsafe_before":
				o.Phase=CapabilityRollback
				o.CommittedDigest=e.Request.Binding.BeforeDigest
				o.BeforeSafe=false
			case "phase":o.Phase="unknown"
			case "zero_age":age=0
			}
			if got:=AssessCapabilityRecovery(raw,o,now,age);got.Advice!="hold_for_review" { t.Fatalf("unsafe advice %+v",got) }
		})
	}
}

func TestCapabilityRecoveryNoopAndMalformedEnvelope(t *testing.T) {
	_,_,o:=capabilityRecoveryFixture(t)
	req:=capabilityTransitionFixture(t)
	req.After=req.Before
	raw,err:=EncodeCapabilityTransition(req)
	if err!=nil { t.Fatal(err) }
	for _,data:=range [][]byte{raw,nil,[]byte("{}")} {
		if got:=AssessCapabilityRecovery(data,o,130,10);got.Advice!="hold_for_review" { t.Fatalf("unsafe advice %+v",got) }
	}
}
