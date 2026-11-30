package decision

// WANFamilyEvidence is supplied by a future trusted observation adapter.
// PathVerified must cover the intended source and native egress, including
// negative observations. A route lookup alone is not sufficient.
type WANFamilyEvidence struct {
	Health       Health
	PathVerified bool
}

func (e WANFamilyEvidence) observed() Health {
	if e.PathVerified && (e.Health == Up || e.Health == Down) {
		return e.Health
	}
	return Unknown
}

// WANObservation describes one bounded measurement window. Scope must be
// derived independently from the boot, WAN identity, routes and delegated
// prefix; it is not proof on its own. ClientIPv6 requires independent
// evidence representative of the delegated LAN path, not a WAN-source probe.
type WANObservation struct {
	Scope        string
	FinishedUnix int64
	IPv4         WANFamilyEvidence
	IPv6         WANFamilyEvidence
	ClientIPv6   WANFamilyEvidence
}

// WANRecoveryPolicy has no implicit defaults. The eventual scheduler and
// calibration choose the timing bounds; repeated evidence is mandatory.
type WANRecoveryPolicy struct {
	AllowIPv4Only   bool
	RecoverySamples int
	MaxAgeSec       int64
	MaxGapSec       int64
}

// WANRecoveryState is volatile, advisory history. It is not a journal,
// committed mode, ownership receipt or authorization to release protection.
type WANRecoveryState struct {
	scope   string
	policy  WANRecoveryPolicy
	last    int64
	streak  int
}

type WANCandidate string

const (
	WANNoCandidate   WANCandidate = "none"
	WANIPv4Candidate WANCandidate = "ipv4_only"
	WANDualCandidate WANCandidate = "dual_stack"
)

type WANAssessment struct {
	Candidate     WANCandidate
	IPv4          Health
	IPv6          Health
	ClientIPv6    Health
	RecoveryRuns  int
	Reason        string
}

// AssessWAN is deliberately separate from EvaluateAdaptive. It never changes
// device selection, ranking, projection, or the native marked interlock.
// Even a candidate requires separate policy/containment/transition validation.
// No candidate is NOT permission to remove a committed guard.
func AssessWAN(p WANRecoveryPolicy, now int64, currentScope string, obs WANObservation, prior WANRecoveryState) (WANAssessment, WANRecoveryState) {
	s := prior
	out := WANAssessment{Candidate: WANNoCandidate, IPv4: Unknown, IPv6: Unknown, ClientIPv6: Unknown}
	reset := func(reason string) (WANAssessment, WANRecoveryState) {
		s.streak = 0
		out.Reason = reason
		return out, s
	}
	if p.RecoverySamples < 2 || p.MaxAgeSec <= 0 || p.MaxGapSec <= 0 || now <= 0 {
		return reset("invalid_policy_or_clock")
	}
	if s.scope != currentScope || s.policy != p {
		s.scope, s.policy, s.streak = currentScope, p, 0
	}
	if currentScope == "" || obs.Scope != currentScope {
		return reset("scope_unverified")
	}
	if obs.FinishedUnix <= 0 || obs.FinishedUnix > now || now-obs.FinishedUnix > p.MaxAgeSec {
		return reset("sample_not_fresh")
	}
	if obs.FinishedUnix <= s.last {
		return reset("sample_replayed_or_clock_regressed")
	}
	if s.last > 0 && obs.FinishedUnix-s.last > p.MaxGapSec {
		s.streak = 0
	}
	s.last = obs.FinishedUnix
	out.IPv4, out.IPv6, out.ClientIPv6 = obs.IPv4.observed(), obs.IPv6.observed(), obs.ClientIPv6.observed()
	if out.IPv4 != Up {
		return reset("ipv4_not_verified_up")
	}
	if out.IPv6 == Down || out.ClientIPv6 == Down {
		if !p.AllowIPv4Only {
			return reset("degraded_policy_disabled")
		}
		out.Candidate = WANIPv4Candidate
		return reset("confirmed_ipv6_failure")
	}
	if out.IPv6 != Up || out.ClientIPv6 != Up {
		return reset("ipv6_recovery_unverified")
	}
	if s.streak < p.RecoverySamples {
		s.streak++
	}
	out.RecoveryRuns = s.streak
	if s.streak < p.RecoverySamples {
		out.Reason = "recovery_stabilizing"
		return out, s
	}
	out.Candidate, out.Reason = WANDualCandidate, "dual_stack_recovery_candidate"
	return out, s
}
