package config

import (
	"fmt"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
	"math"
	"net/netip"
)

// AdaptiveProfile adds stability controls to the frozen parity profile.
// These initial values are provisional, not physically calibrated.
type AdaptiveProfile struct {
	TargetsIPv6          []string `json:"targets_ipv6"`
	Name                 string  `json:"name"`
	Policy               Profile `json:"policy"`
	SwitchStableRuns     int     `json:"switch_stable_runs"`
	VPNReturnToleranceMS float64 `json:"vpn_return_tolerance_ms"`
	LossPenaltyMS        float64 `json:"loss_penalty_ms_per_percent"`
}

func Adaptive(name string) (AdaptiveProfile, error) {
	p := AdaptiveProfile{TargetsIPv6: []string{"2001:4860:4860::8888", "2606:4700:4700::1111"}, Name: name, Policy: LegacyBalanced(), SwitchStableRuns: 2, VPNReturnToleranceMS: 10, LossPenaltyMS: 10}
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
	if !validTargets(p.Policy.Targets, true) || !validTargets(p.TargetsIPv6, false) || p.Policy.PingCount > 5 || p.Policy.PingTimeoutSec > 3 {
		return fmt.Errorf("invalid or unbounded dual-family probe targets/count/timeout")
	}
	for _, n := range []float64{p.Policy.SwitchMarginMS, p.Policy.QuarantineScore, p.Policy.WANAdvantageMS, p.Policy.VPNBackMarginMS, p.Policy.ReturnDefaultMarginMS, p.VPNReturnToleranceMS, p.LossPenaltyMS} {
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 { return fmt.Errorf("invalid profile metric") }
	}
	if p.Name == "" || p.SwitchStableRuns < 1 || p.LossPenaltyMS < 0 ||
		p.VPNReturnToleranceMS < 0 || p.VPNReturnToleranceMS >= p.Policy.WANAdvantageMS {
		return fmt.Errorf("invalid adaptive profile or overlapping WAN/return thresholds")
	}
	return nil
}

func validTargets(targets []string, v4 bool) bool {
	if len(targets) == 0 || len(targets) > 3 { return false }
	seen := map[netip.Addr]bool{}
	for _, raw := range targets {
		addr, err := netip.ParseAddr(raw)
		if err != nil || addr.Is4() != v4 || addr.Is4In6() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Zone() != "" || seen[addr] {
			return false
		}
		seen[addr] = true
	}
	return true
}

 // Fingerprint binds counters to the complete policy, not just its label.
 func(p AdaptiveProfile) Fingerprint()(string,error){
  if e:=p.Validate();e!=nil{return "",e}
  raw,e:=json.Marshal(p);if e!=nil{return "",e}
  sum:=sha256.Sum256(raw);return hex.EncodeToString(sum[:]),nil
 }
