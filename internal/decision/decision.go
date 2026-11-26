package decision

import (
	"math"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
)

type Mode string

const (
	ModeWAN Mode = "wan"
	ModeVPN Mode = "vpn"
)

type Action string

const (
	ActionNone          Action = "none"
	ActionSwitchVPN     Action = "switch_vpn"
	ActionFallbackWAN   Action = "fallback_wan"
	ActionReturnVPN     Action = "return_vpn"
	ActionReturnDefault Action = "return_default"
)

type Candidate struct {
	Name      string  `json:"name"`
	Score     float64 `json:"score"`
	Available bool    `json:"available"`
}

type State struct {
	LastSwitchUnix  int64            `json:"last_switch_unix"`
	WANBadVPNRuns   int              `json:"wan_bad_vpn_runs"`
	WANGoodVPNRuns  int              `json:"wan_good_vpn_runs"`
	ReturnStable    int              `json:"return_stable_runs"`
	DegradeRuns     map[string]int   `json:"degrade_runs,omitempty"`
	QuarantineUntil map[string]int64 `json:"quarantine_until,omitempty"`
}

type Snapshot struct {
	NowUnix    int64       `json:"now_unix"`
	Mode       Mode        `json:"mode"`
	CurrentVPN string      `json:"current_vpn,omitempty"`
	WAN        Candidate   `json:"wan"`
	VPNs       []Candidate `json:"vpns"`
	State      State       `json:"state"`
}

type Result struct {
	Action  Action     `json:"action"`
	From    string     `json:"from,omitempty"`
	To      string     `json:"to,omitempty"`
	Reason  string     `json:"reason"`
	BestVPN *Candidate `json:"best_vpn,omitempty"`
	State   State      `json:"state"`
}

func Evaluate(profile config.Profile, in Snapshot) Result {
	state := cloneState(in.State)
	vpns, best := updateQuarantineAndSelect(profile, in.NowUnix, in.VPNs, &state)

	result := Result{Action: ActionNone, Reason: "no_change", BestVPN: best, State: state}
	current, currentOK := candidateByName(vpns, in.CurrentVPN)

	if in.Mode == ModeVPN {
		switchReason := "already_best"
		shouldSwitch := false
		switch {
		case in.CurrentVPN == "" || !currentOK || !current.Available:
			shouldSwitch = best != nil
			switchReason = "current_unavailable"
		case best == nil:
			switchReason = "no_best_available"
		case best.Name == in.CurrentVPN:
			switchReason = "already_best"
		case current.Score-best.Score >= profile.SwitchMarginMS:
			shouldSwitch = true
			switchReason = "better_vpn_over_margin"
		default:
			switchReason = "better_vpn_below_margin"
		}

		if shouldSwitch {
			if cooldownOK(profile, in.NowUnix, state.LastSwitchUnix) {
				markSwitch(&state, in.NowUnix)
				result.Action = ActionSwitchVPN
				result.From = in.CurrentVPN
				result.To = best.Name
				result.Reason = switchReason
				result.State = state
				return result
			}
			switchReason = "cooldown_active"
		}
		result.Reason = switchReason

		if profile.WANFallbackEnabled && in.WAN.Available && best != nil {
			if best.Score-in.WAN.Score >= profile.WANAdvantageMS {
				state.WANBadVPNRuns++
			} else {
				state.WANBadVPNRuns = 0
			}
			if state.WANBadVPNRuns >= profile.WANStableRuns && cooldownOK(profile, in.NowUnix, state.LastSwitchUnix) {
				markSwitch(&state, in.NowUnix)
				result.Action = ActionFallbackWAN
				result.From = in.CurrentVPN
				result.To = "wan"
				result.Reason = "wan_better_stable"
				result.State = state
				return result
			}
		}

		if in.CurrentVPN != "" && in.CurrentVPN != profile.DefaultVPN && currentOK && current.Available {
			if state.LastSwitchUnix > 0 && in.NowUnix-state.LastSwitchUnix >= profile.ReturnDefaultDelaySec {
				def, ok := candidateByName(vpns, profile.DefaultVPN)
				if !ok || !def.Available {
					state.ReturnStable = 0
				} else if current.Score-def.Score >= profile.ReturnDefaultMarginMS {
					state.ReturnStable++
				} else {
					state.ReturnStable = 0
				}
				if state.ReturnStable >= profile.ReturnDefaultStableRuns && cooldownOK(profile, in.NowUnix, state.LastSwitchUnix) {
					markSwitch(&state, in.NowUnix)
					result.Action = ActionReturnDefault
					result.From = in.CurrentVPN
					result.To = profile.DefaultVPN
					result.Reason = "default_better_stable"
					result.State = state
					return result
				}
			}
		}
	} else if in.Mode == ModeWAN {
		if in.WAN.Available && best != nil {
			if in.WAN.Score-best.Score >= profile.VPNBackMarginMS {
				state.WANGoodVPNRuns++
			} else {
				state.WANGoodVPNRuns = 0
			}
			if state.WANGoodVPNRuns >= profile.VPNBackStableRuns && cooldownOK(profile, in.NowUnix, state.LastSwitchUnix) {
				markSwitch(&state, in.NowUnix)
				result.Action = ActionReturnVPN
				result.From = "wan"
				result.To = best.Name
				result.Reason = "vpn_better_stable"
				result.State = state
				return result
			}
		}
	}

	result.State = state
	return result
}

func updateQuarantineAndSelect(profile config.Profile, now int64, vpns []Candidate, state *State) ([]Candidate, *Candidate) {
	ensureMaps(state)
	candidates := append([]Candidate(nil), vpns...)
	quarantined := make(map[string]bool, len(candidates))

	for _, candidate := range candidates {
		until := state.QuarantineUntil[candidate.Name]
		if until > 0 && now >= until {
			state.QuarantineUntil[candidate.Name] = 0
			state.DegradeRuns[candidate.Name] = 0
			until = 0
		}
		if until > now {
			quarantined[candidate.Name] = true
		}
		if !candidate.Available {
			continue
		}
		if profile.QuarantineEnabled && candidate.Score > profile.QuarantineScore {
			state.DegradeRuns[candidate.Name]++
			if state.DegradeRuns[candidate.Name] >= profile.QuarantineRuns && !quarantined[candidate.Name] {
				state.QuarantineUntil[candidate.Name] = now + profile.QuarantineAvoidSec
				state.DegradeRuns[candidate.Name] = 0
				quarantined[candidate.Name] = true
			}
		} else if state.DegradeRuns[candidate.Name] != 0 {
			state.DegradeRuns[candidate.Name] = 0
		}
	}

	bestIndex := -1
	bestScore := math.Inf(1)
	availableCount := 0
	for i, candidate := range candidates {
		if !candidate.Available {
			continue
		}
		availableCount++
		if quarantined[candidate.Name] {
			continue
		}
		if candidate.Score < bestScore {
			bestIndex = i
			bestScore = candidate.Score
		}
	}

	if bestIndex == -1 && availableCount > 0 {
		for i, candidate := range candidates {
			if candidate.Available && candidate.Score < bestScore {
				bestIndex = i
				bestScore = candidate.Score
			}
		}
	}
	if bestIndex < 0 {
		return candidates, nil
	}
	best := candidates[bestIndex]
	return candidates, &best
}

func candidateByName(vpns []Candidate, name string) (Candidate, bool) {
	for _, candidate := range vpns {
		if candidate.Name == name {
			return candidate, true
		}
	}
	return Candidate{}, false
}

func cooldownOK(profile config.Profile, now, lastSwitch int64) bool {
	if lastSwitch <= 0 {
		return true
	}
	return now >= lastSwitch && now-lastSwitch >= profile.CooldownSec
}

func markSwitch(state *State, now int64) {
	state.LastSwitchUnix = now
	state.WANBadVPNRuns = 0
	state.WANGoodVPNRuns = 0
	state.ReturnStable = 0
}

func cloneState(in State) State {
	out := in
	out.DegradeRuns = make(map[string]int, len(in.DegradeRuns))
	for k, v := range in.DegradeRuns {
		out.DegradeRuns[k] = v
	}
	out.QuarantineUntil = make(map[string]int64, len(in.QuarantineUntil))
	for k, v := range in.QuarantineUntil {
		out.QuarantineUntil[k] = v
	}
	return out
}

func ensureMaps(state *State) {
	if state.DegradeRuns == nil {
		state.DegradeRuns = make(map[string]int)
	}
	if state.QuarantineUntil == nil {
		state.QuarantineUntil = make(map[string]int64)
	}
}
