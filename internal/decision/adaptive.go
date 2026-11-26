package decision

import (
	"sort"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
)

type Health string

const (
	Up      Health = "up"
	Down    Health = "down"
	Unknown Health = "unknown"
)

type Path struct {
	Name   string  `json:"name"`
	Health Health  `json:"health"`
	Score  float64 `json:"score"`
}

type AdaptiveState struct {
	State
	PendingVPN  string `json:"pending_vpn,omitempty"`
	PendingRuns int    `json:"pending_runs,omitempty"`
}

type AdaptiveResult struct {
	Destination string        `json:"destination"`
	Reason      string        `json:"reason"`
	Verified    bool          `json:"verified"`
	State       AdaptiveState `json:"state"`
}

// EvaluateAdaptive consumes a single verified dual-family ranking. Legacy
// Evaluate remains the parity oracle, never a second active controller.
func EvaluateAdaptive(p config.AdaptiveProfile, now int64, current, preferred string, paths []Path, prior AdaptiveState) AdaptiveResult {
	s := prior
	s.State = cloneState(prior.State)
	ensureMaps(&s.State)
	paths = append([]Path(nil), paths...)
	sort.Slice(paths, func(i, j int) bool { return paths[i].Name < paths[j].Name })
	byName := map[string]Path{}
	var vpns []Candidate
	for _, path := range paths {
		byName[path.Name] = path
		if path.Name != "wan" {
			vpns = append(vpns, Candidate{Name: path.Name, Available: path.Health == Up, Score: path.Score})
			if path.Health != Up {
				s.DegradeRuns[path.Name] = 0
			}
		}
	}
	_, best := updateQuarantineAndSelect(p.Policy, now, vpns, &s.State)
	cur, wan := byName[current], byName["wan"]
	hold := func(reason string) AdaptiveResult {
		return AdaptiveResult{Destination: current, Reason: reason, Verified: cur.Health == Up, State: s}
	}
	clearPending := func() { s.PendingVPN = ""; s.PendingRuns = 0 }
	switchTo := func(dest, reason string) AdaptiveResult {
		markSwitch(&s.State, now)
		clearPending()
		return AdaptiveResult{Destination: dest, Reason: reason, Verified: true, State: s}
	}
	if cur.Health != Up {
		s.WANBadVPNRuns, s.WANGoodVPNRuns, s.ReturnStable = 0, 0, 0
		clearPending()
		if cur.Health != Down {
			return hold("current_health_unknown")
		}
		// A confirmed outage bypasses cooldown, but the replacement must
		// itself be verified up on both families.
		if best != nil {
			return switchTo(best.Name, "confirmed_outage_vpn")
		}
		if current != "wan" && p.Policy.WANFallbackEnabled && wan.Health == Up {
			return switchTo("wan", "confirmed_outage_no_verified_vpn")
		}
		return hold("no_verified_replacement")
	}
	cool := cooldownOK(p.Policy, now, s.LastSwitchUnix)
	if current == "wan" {
		clearPending()
		s.WANBadVPNRuns, s.ReturnStable = 0, 0
		if best != nil && best.Score <= p.Policy.QuarantineScore && best.Score <= wan.Score+p.VPNReturnToleranceMS {
			s.WANGoodVPNRuns++
			if cool && s.WANGoodVPNRuns >= p.Policy.VPNBackStableRuns {
				return switchTo(best.Name, "vpn_recovered_within_tolerance")
			}
		} else {
			s.WANGoodVPNRuns = 0
		}
		return hold("wan_stable_or_waiting")
	}
	s.WANGoodVPNRuns = 0
	// Compare WAN with the best verified VPN, not just the current tunnel.
	if p.Policy.WANFallbackEnabled && wan.Health == Up && best != nil &&
		best.Score-wan.Score >= p.Policy.WANAdvantageMS {
		s.WANBadVPNRuns++
		if cool && s.WANBadVPNRuns >= p.Policy.WANStableRuns {
			return switchTo("wan", "wan_better_stable")
		}
	} else {
		s.WANBadVPNRuns = 0
	}
	if best != nil && best.Name != current && cur.Score-best.Score >= p.Policy.SwitchMarginMS {
		if s.PendingVPN == best.Name {
			s.PendingRuns++
		} else {
			s.PendingVPN, s.PendingRuns = best.Name, 1
		}
		if cool && s.PendingRuns >= p.SwitchStableRuns {
			return switchTo(best.Name, "better_vpn_stable")
		}
	} else {
		clearPending()
	}
	def := byName[preferred]
	if preferred != current && preferred != "wan" && def.Health == Up &&
		s.QuarantineUntil[preferred] <= now &&
		s.LastSwitchUnix > 0 && now-s.LastSwitchUnix >= p.Policy.ReturnDefaultDelaySec &&
		cur.Score-def.Score >= p.Policy.ReturnDefaultMarginMS {
		s.ReturnStable++
		if cool && s.ReturnStable >= p.Policy.ReturnDefaultStableRuns {
			return switchTo(preferred, "director_preference_better_stable")
		}
	} else {
		s.ReturnStable = 0
	}
	return hold("vpn_stable_or_waiting")
}
