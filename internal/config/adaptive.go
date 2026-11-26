package config

import "fmt"

// AdaptiveProfile adds stability controls to the frozen parity profile.
// These initial values are provisional, not physically calibrated.
type AdaptiveProfile struct {
	Name                 string  `json:"name"`
	Policy               Profile `json:"policy"`
	SwitchStableRuns     int     `json:"switch_stable_runs"`
	VPNReturnToleranceMS float64 `json:"vpn_return_tolerance_ms"`
	LossPenaltyMS        float64 `json:"loss_penalty_ms_per_percent"`
}

func Adaptive(name string) (AdaptiveProfile, error) {
	p := AdaptiveProfile{Name: name, Policy: LegacyBalanced(), SwitchStableRuns: 2, VPNReturnToleranceMS: 10, LossPenaltyMS: 10}
	switch name {
	case "balanced":
	case "performance":
		p.Policy.CooldownSec = 180
		p.Policy.SwitchMarginMS = 10
		p.Policy.WANStableRuns = 2
		p.Policy.VPNBackStableRuns = 3
		p.Policy.ReturnDefaultDelaySec = 900
		p.Policy.QuarantineAvoidSec = 900
	case "stability":
		p.Policy.CooldownSec = 900
		p.Policy.SwitchMarginMS = 25
		p.Policy.WANAdvantageMS = 35
		p.Policy.WANStableRuns = 5
		p.Policy.VPNBackStableRuns = 5
		p.Policy.ReturnDefaultDelaySec = 7200
		p.SwitchStableRuns = 4
	default:
		return AdaptiveProfile{}, fmt.Errorf("unknown profile %q", name)
	}
	return p, p.Validate()
}

func (p AdaptiveProfile) Validate() error {
	if err := p.Policy.Validate(); err != nil {
		return err
	}
	if p.Name == "" || p.SwitchStableRuns < 1 || p.LossPenaltyMS < 0 ||
		p.VPNReturnToleranceMS < 0 || p.VPNReturnToleranceMS >= p.Policy.WANAdvantageMS {
		return fmt.Errorf("invalid adaptive profile or overlapping WAN/return thresholds")
	}
	return nil
}
