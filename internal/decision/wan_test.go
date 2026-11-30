package decision

import "testing"

func wanEvidence(h Health, verified bool) WANFamilyEvidence {
	return WANFamilyEvidence{Health: h, PathVerified: verified}
}

func wanSample(at int64, scope string, v4, v6, client Health) WANObservation {
	return WANObservation{Scope: scope, FinishedUnix: at, IPv4: wanEvidence(v4, true),
		IPv6: wanEvidence(v6, true), ClientIPv6: wanEvidence(client, true)}
}

func TestWANFamilyEligibility(t *testing.T) {
	for _, tc := range []struct {
		name string
		v4, v6, client Health
		allow bool
		want WANCandidate
	}{
		{"confirmed_wan_failure", Up, Down, Unknown, true, WANIPv4Candidate},
		{"confirmed_client_failure", Up, Up, Down, true, WANIPv4Candidate},
		{"policy_disabled", Up, Down, Down, false, WANNoCandidate},
		{"both_down", Down, Down, Down, true, WANNoCandidate},
		{"ipv6_only", Down, Up, Up, true, WANNoCandidate},
		{"unknown_ipv4", Unknown, Down, Down, true, WANNoCandidate},
		{"unknown_ipv6", Up, Unknown, Unknown, true, WANNoCandidate},
		{"router_only", Up, Up, Unknown, true, WANNoCandidate},
		{"single_positive_sample", Up, Up, Up, true, WANNoCandidate},
		{"invalid_v4", Health("invalid"), Down, Down, true, WANNoCandidate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := WANRecoveryPolicy{tc.allow, 3, 10, 10}
			got, _ := AssessWAN(p, 100, "a", wanSample(100, "a", tc.v4, tc.v6, tc.client), WANRecoveryState{})
			if got.Candidate != tc.want {
				t.Fatalf("got %+v, want %s", got, tc.want)
			}
		})
	}
}

func TestWANRecoverySequence(t *testing.T) {
	p := WANRecoveryPolicy{true, 3, 10, 10}
	var s WANRecoveryState
	for _, tc := range []struct {
		at int64
		v4, v6, client Health
		want WANCandidate
		runs int
	}{
		{100, Up, Down, Unknown, WANIPv4Candidate, 0},
		{101, Up, Up, Up, WANNoCandidate, 1},
		{102, Up, Up, Unknown, WANNoCandidate, 0},
		{103, Up, Up, Up, WANNoCandidate, 1},
		{104, Up, Up, Up, WANNoCandidate, 2},
		{105, Up, Up, Up, WANDualCandidate, 3},
		{106, Up, Up, Up, WANDualCandidate, 3},
		{107, Up, Down, Unknown, WANIPv4Candidate, 0},
		{108, Up, Up, Up, WANNoCandidate, 1},
		{109, Down, Up, Up, WANNoCandidate, 0},
	} {
		var got WANAssessment
		got, s = AssessWAN(p, tc.at, "a", wanSample(tc.at, "a", tc.v4, tc.v6, tc.client), s)
		if got.Candidate != tc.want || got.RecoveryRuns != tc.runs {
			t.Fatalf("at %d: got %+v, want %s/%d", tc.at, got, tc.want, tc.runs)
		}
	}
}

func TestWANRecoveryEvidenceBoundaries(t *testing.T) {
	p := WANRecoveryPolicy{true, 2, 10, 10}
	for _, name := range []string{"duplicate", "older", "future", "stale", "gap", "scope_changed", "scope_mismatch", "empty_scope", "policy_changed", "invalid_policy", "bad_clock", "unverified_v4", "unverified_v6", "unverified_client", "unknown_health", "unverified_failure"} {
		t.Run(name, func(t *testing.T) {
			_, prior := AssessWAN(p, 100, "a", wanSample(100, "a", Up, Up, Up), WANRecoveryState{})
			policy, now, scope := p, int64(101), "a"
			obs := wanSample(101, "a", Up, Up, Up)
			switch name {
			case "duplicate":
				obs.FinishedUnix = 100
			case "older":
				obs.FinishedUnix = 99
			case "future":
				obs.FinishedUnix = 102
			case "stale":
				now = 112
			case "gap":
				now, obs.FinishedUnix = 111, 111
			case "scope_changed":
				scope, obs.Scope = "b", "b"
			case "scope_mismatch":
				obs.Scope = "b"
			case "empty_scope":
				scope, obs.Scope = "", ""
			case "policy_changed":
				policy.MaxAgeSec++
			case "invalid_policy":
				policy.RecoverySamples = 1
			case "bad_clock":
				now = 0
			case "unverified_v4":
				obs.IPv4.PathVerified = false
			case "unverified_v6":
				obs.IPv6.PathVerified = false
			case "unverified_client":
				obs.ClientIPv6.PathVerified = false
			case "unknown_health":
				obs.IPv6.Health = Unknown
			case "unverified_failure":
				obs.IPv6 = wanEvidence(Down, false)
				obs.ClientIPv6 = wanEvidence(Down, false)
			}
			got, next := AssessWAN(policy, now, scope, obs, prior)
			if got.Candidate != WANNoCandidate || got.RecoveryRuns >= 2 {
				t.Fatalf("unsafe candidate: %+v", got)
			}
			if next.last < prior.last {
				t.Fatal("replay watermark regressed")
			}
		})
	}
}

func TestWANRecoveryScopeReplayAndRestart(t *testing.T) {
	p := WANRecoveryPolicy{true, 2, 10, 10}
	_, s := AssessWAN(p, 100, "a", wanSample(100, "a", Up, Up, Up), WANRecoveryState{})
	got, s := AssessWAN(p, 101, "b", wanSample(101, "b", Up, Up, Up), s)
	if got.RecoveryRuns != 1 || got.Candidate != WANNoCandidate {
		t.Fatalf("scope change carried recovery history: %+v", got)
	}
	got, s = AssessWAN(p, 102, "a", wanSample(100, "a", Up, Up, Up), s)
	if got.Candidate != WANNoCandidate || got.RecoveryRuns != 0 {
		t.Fatalf("old scope replay: %+v", got)
	}
	got, _ = AssessWAN(p, 103, "a", wanSample(103, "a", Up, Up, Up), WANRecoveryState{})
	if got.Candidate != WANNoCandidate || got.RecoveryRuns != 1 {
		t.Fatalf("restart promoted immediately: %+v", got)
	}
}
