package config

import "fmt"

type Profile struct {
	Targets                 []string `json:"targets"`
	PingCount               int      `json:"ping_count"`
	PingTimeoutSec          int      `json:"ping_timeout_sec"`
	DefaultVPN              string   `json:"default_vpn"`
	SwitchMarginMS          float64  `json:"switch_margin_ms"`
	CooldownSec             int64    `json:"cooldown_sec"`
	HandshakeMaxAgeSec      int64    `json:"handshake_max_age_sec"`
	QuarantineEnabled       bool     `json:"quarantine_enabled"`
	QuarantineScore         float64  `json:"quarantine_score"`
	QuarantineRuns          int      `json:"quarantine_runs"`
	QuarantineAvoidSec      int64    `json:"quarantine_avoid_sec"`
	WANFallbackEnabled      bool     `json:"wan_fallback_enabled"`
	WANAdvantageMS          float64  `json:"wan_advantage_ms"`
	WANStableRuns           int      `json:"wan_stable_runs"`
	VPNBackMarginMS         float64  `json:"vpn_back_margin_ms"`
	VPNBackStableRuns       int      `json:"vpn_back_stable_runs"`
	ReturnDefaultMarginMS   float64  `json:"return_default_margin_ms"`
	ReturnDefaultDelaySec   int64    `json:"return_default_delay_sec"`
	ReturnDefaultStableRuns int      `json:"return_default_stable_runs"`
}

func LegacyBalanced() Profile {
	return Profile{
		Targets:                 []string{"8.8.8.8", "1.1.1.1"},
		PingCount:               3,
		PingTimeoutSec:          1,
		DefaultVPN:              "wgc1",
		SwitchMarginMS:          15,
		CooldownSec:             600,
		HandshakeMaxAgeSec:      180,
		QuarantineEnabled:       true,
		QuarantineScore:         120,
		QuarantineRuns:          3,
		QuarantineAvoidSec:      1800,
		WANFallbackEnabled:      true,
		WANAdvantageMS:          20,
		WANStableRuns:           3,
		VPNBackMarginMS:         10,
		VPNBackStableRuns:       5,
		ReturnDefaultMarginMS:   5,
		ReturnDefaultDelaySec:   3600,
		ReturnDefaultStableRuns: 5,
	}
}

func (p Profile) Validate() error {
	if len(p.Targets) == 0 || p.PingCount < 1 || p.PingTimeoutSec < 1 {
		return fmt.Errorf("invalid probe configuration")
	}
	if p.DefaultVPN == "" {
		return fmt.Errorf("default_vpn must not be empty")
	}
	if p.SwitchMarginMS < 0 || p.CooldownSec < 0 || p.HandshakeMaxAgeSec < 0 {
		return fmt.Errorf("switch/cooldown/handshake values must be non-negative")
	}
	if p.QuarantineRuns < 1 || p.QuarantineAvoidSec < 0 || p.QuarantineScore < 0 {
		return fmt.Errorf("invalid quarantine configuration")
	}
	if p.WANStableRuns < 1 || p.VPNBackStableRuns < 1 || p.WANAdvantageMS < 0 || p.VPNBackMarginMS < 0 {
		return fmt.Errorf("invalid WAN failover configuration")
	}
	if p.ReturnDefaultStableRuns < 1 || p.ReturnDefaultDelaySec < 0 || p.ReturnDefaultMarginMS < 0 {
		return fmt.Errorf("invalid default-return configuration")
	}
	return nil
}
