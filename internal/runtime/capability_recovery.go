package runtime

import (
	"crypto/sha256"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// These are offline assessment phases, NOT control.Record phases. A future
// integration must use the existing shared journal, ordered receipts and lock.
type CapabilityRecoveryPhase string

const (
	CapabilityPrepared CapabilityRecoveryPhase = "prepared"
	CapabilityGuarded CapabilityRecoveryPhase = "guarded"
	CapabilityApplying CapabilityRecoveryPhase = "applying"
	CapabilityPersisting CapabilityRecoveryPhase = "persisting"
	CapabilityRollback CapabilityRecoveryPhase = "rollback"
	CapabilityReleaseAfter CapabilityRecoveryPhase = "release_after"
	CapabilityReleaseBefore CapabilityRecoveryPhase = "release_before"
	CapabilityCleanupAfter CapabilityRecoveryPhase = "cleanup_after"
	CapabilityCleanupBefore CapabilityRecoveryPhase = "cleanup_before"
)

type CapabilityGuardState string

const (
	CapabilityGuardAttached CapabilityGuardState = "exact_attached"
	CapabilityGuardDetached CapabilityGuardState = "exact_detached"
)

// CapabilityActivePolicy is the observed complete active rule body set.
// Attachment order, exact names, ownership, native interactions and guard
// receipts must be checked independently; bodies alone are insufficient.
type CapabilityActivePolicy struct {
	IPv4 [][]string
	IPv6 [][]string
	Mark6 [][]string
}

// CapabilityRecoveryObservation is a synthetic contract for a future trusted
// adapter. All claims must be independently collected under the control lock.
// ExpectedAfterDigest is the future journal's exact committed-record digest,
// not the envelope hash; no such committed record is implemented here.
// AuditComplete includes exact ownership, receipt/phase/attachment ordering,
// no foreign rules, and no unaccounted objects. Side safety is fresh policy
// admission and containment proof, not merely equality or WAN reachability.
type CapabilityRecoveryObservation struct {
	EnvelopeDigest string
	BootID string
	IntentFingerprint string
	ProfileFingerprint string
	ExpectedAfterDigest string
	CommittedDigest string
	Phase CapabilityRecoveryPhase
	ObservedUnix int64
	AuditComplete bool
	Guard4 CapabilityGuardState
	Guard6 CapabilityGuardState
	Ledger kernelrules.Ledger
	Active CapabilityActivePolicy
	BeforeSafe bool
	AfterSafe bool
}

type CapabilityRecoveryAssessment struct {
	Advice string
	Reason string
}

// AssessCapabilityRecovery never writes, releases, persists or grants
// authority. Advice names the next verification candidate, not a command.
// In particular a mixed policy is not repaired by guessing a side, and
// rollback to an unhealthy or unverified prior policy stays guarded.
func AssessCapabilityRecovery(raw []byte, o CapabilityRecoveryObservation, now,maxAge int64) CapabilityRecoveryAssessment {
	hold:=func(reason string) CapabilityRecoveryAssessment {
		return CapabilityRecoveryAssessment{Advice:"hold_for_review",Reason:reason}
	}
	advice:=func(next string) CapabilityRecoveryAssessment {
		return CapabilityRecoveryAssessment{Advice:next,Reason:"offline_candidate_requires_live_recheck"}
	}
	e,err:=DecodeCapabilityTransition(raw)
	if err!=nil || e.Preview.Action!="guarded_change" { return hold("invalid_or_noop_transition") }
	id:=e.Request.Binding
	if o.EnvelopeDigest!=fmt.Sprintf("%x",sha256.Sum256(raw)) || o.BootID!=id.BootID ||
		o.IntentFingerprint!=id.IntentFingerprint || o.ProfileFingerprint!=id.ProfileFingerprint {
		return hold("identity_mismatch")
	}
	if !digestPattern.MatchString(o.ExpectedAfterDigest) || o.ExpectedAfterDigest==id.BeforeDigest {
		return hold("invalid_commit_binding")
	}
	if maxAge<=0 || o.ObservedUnix<id.PreparedUnix || o.ObservedUnix>now || now-o.ObservedUnix>maxAge {
		return hold("observation_not_fresh")
	}
	if !o.AuditComplete || o.Ledger.Validate()!=nil { return hold("incomplete_native_audit") }
	beforeCommitted:=o.CommittedDigest==id.BeforeDigest
	afterCommitted:=o.CommittedDigest==o.ExpectedAfterDigest
	if !beforeCommitted&&!afterCommitted { return hold("unknown_committed_side") }
	validGuard:=func(g CapabilityGuardState) bool { return g==CapabilityGuardAttached||g==CapabilityGuardDetached }
	if !validGuard(o.Guard4)||!validGuard(o.Guard6) { return hold("guard_uncertain") }
	both:=o.Guard4==CapabilityGuardAttached&&o.Guard6==CapabilityGuardAttached
	neither:=o.Guard4==CapabilityGuardDetached&&o.Guard6==CapabilityGuardDetached
	matches:=func(l kernelrules.CapabilityLedgerPreview, v CapabilityActivePolicy) bool {
		return sameRules(l.IPv4,o.Ledger.IPv4)&&sameRules(l.IPv6,o.Ledger.IPv6)&&reflect.DeepEqual(v,o.Active)
	}
	p:=e.Preview
	old:=matches(p.BeforeLedger,CapabilityActivePolicy{p.BeforeFirewall.FinalIPv4,p.BeforeFirewall.FinalIPv6,p.BeforeFirewall.IPv6Mark})
	next:=matches(p.AfterLedger,CapabilityActivePolicy{p.TransitionFirewall.FinalIPv4,p.TransitionFirewall.FinalIPv6,p.TransitionFirewall.IPv6Mark})
	// No selection based on a matching shared ledger alone.
	if !old&&!next { return hold("mixed_or_unrecognized_policy") }
	switch o.Phase {
	case CapabilityPrepared:
		if beforeCommitted&&old&&neither&&o.BeforeSafe { return advice("verify_detached_cancellation") }
	case CapabilityGuarded:
		if beforeCommitted&&old&&both&&o.BeforeSafe { return advice("verify_guarded_rollback") }
	case CapabilityApplying:
		if beforeCommitted&&both&&o.BeforeSafe { return advice("verify_guarded_rollback") }
	case CapabilityPersisting:
		if both&&next&&o.AfterSafe {
			if beforeCommitted { return advice("verify_persist_retry") }
			if afterCommitted { return advice("verify_after_release") }
		}
	case CapabilityRollback:
		if beforeCommitted&&both&&o.BeforeSafe {
			if old { return advice("verify_before_release") }
			return advice("verify_guarded_rollback")
		}
	case CapabilityReleaseAfter:
		if afterCommitted&&next&&o.AfterSafe { return advice("verify_after_release") }
	case CapabilityReleaseBefore:
		if beforeCommitted&&old&&o.BeforeSafe { return advice("verify_before_release") }
	case CapabilityCleanupAfter:
		if afterCommitted&&next&&neither&&o.AfterSafe { return advice("verify_after_cleanup") }
	case CapabilityCleanupBefore:
		if beforeCommitted&&old&&neither&&o.BeforeSafe { return advice("verify_before_cleanup") }
	default:
		return hold("unknown_phase")
	}
	return hold("phase_policy_or_guard_mismatch")
}
