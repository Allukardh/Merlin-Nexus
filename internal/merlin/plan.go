package merlin

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/iprule"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
	"github.com/Allukardh/Merlin-Nexus/internal/score"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type Metric struct {
	Name         string           `json:"name"`
	Available    bool             `json:"available"`
	Score        float64          `json:"score,omitempty"`
	Ping         *probe.PingStats `json:"ping,omitempty"`
	HandshakeAge int64            `json:"handshake_age_sec,omitempty"`
	Error        string           `json:"error,omitempty"`
}

type DevicePlan struct {
	Label         string          `json:"label"`
	IP            string          `json:"ip"`
	BaseInterface string          `json:"base_interface"`
	CurrentMode   decision.Mode   `json:"current_mode"`
	CurrentVPN    string          `json:"current_vpn,omitempty"`
	CurrentSource string          `json:"current_source"`
	Decision      decision.Result `json:"decision"`
}

type Plan struct {
	Inspection Snapshot     `json:"inspection"`
	WAN        Metric       `json:"wan"`
	VPNs       []Metric     `json:"vpns"`
	Devices    []DevicePlan `json:"devices"`
}

func BuildPlan(ctx context.Context, runner systemio.Runner, files systemio.FileReader, profile config.Profile, nowUnix int64) Plan {
	return BuildPlanWithStates(ctx, runner, files, profile, nowUnix, nil)
}

func BuildPlanWithStates(ctx context.Context, runner systemio.Runner, files systemio.FileReader, profile config.Profile, nowUnix int64, states map[string]decision.State) Plan {
	inspection := Inspect(ctx, runner, files)
	plan := Plan{Inspection: inspection}

	if inspection.WANInterface == "" {
		plan.WAN = Metric{Name: "wan", Error: "WAN interface is unknown"}
	} else {
		wanPing, err := probe.FirstHealthy(ctx, runner, inspection.WANInterface, profile.Targets, profile.PingCount, profile.PingTimeoutSec)
		if err != nil {
			plan.WAN = Metric{Name: "wan", Error: err.Error()}
		} else {
			plan.WAN = Metric{Name: "wan", Available: true, Ping: &wanPing, Score: score.WAN(wanPing.AvgMS, wanPing.JitterMS())}
		}
	}

	candidates := make([]decision.Candidate, 0, len(inspection.WireGuard))
	for _, wg := range inspection.WireGuard {
		metric := Metric{Name: wg.Name}
		if !wg.RouteTablePresent {
			metric.Error = "route table is missing or empty"
			plan.VPNs = append(plan.VPNs, metric)
			candidates = append(candidates, decision.Candidate{Name: wg.Name})
			continue
		}
		if wg.LatestHandshakeUnix <= 0 {
			metric.Error = "no valid WireGuard handshake"
			plan.VPNs = append(plan.VPNs, metric)
			candidates = append(candidates, decision.Candidate{Name: wg.Name})
			continue
		}
		age := nowUnix - wg.LatestHandshakeUnix
		if age < 0 {
			age = 0
		}
		metric.HandshakeAge = age
		pingStats, pingErr := probe.FirstHealthy(ctx, runner, wg.Name, profile.Targets, profile.PingCount, profile.PingTimeoutSec)
		if pingErr != nil {
			metric.Error = pingErr.Error()
			plan.VPNs = append(plan.VPNs, metric)
			candidates = append(candidates, decision.Candidate{Name: wg.Name})
			continue
		}
		metric.Available = true
		metric.Ping = &pingStats
		metric.Score = score.VPN(pingStats.AvgMS, pingStats.JitterMS(), age, profile.HandshakeMaxAgeSec)
		plan.VPNs = append(plan.VPNs, metric)
		candidates = append(candidates, decision.Candidate{Name: wg.Name, Score: metric.Score, Available: true})
	}

	wanCandidate := decision.Candidate{Name: "wan", Score: plan.WAN.Score, Available: plan.WAN.Available}
	for _, dev := range inspection.ManagedDevices {
		mode, current, source := currentForDevice(dev)
		deviceState := decision.State{}
		if states != nil {
			deviceState = states[dev.IP]
		}
		res := decision.Evaluate(profile, decision.Snapshot{
			NowUnix:    nowUnix,
			Mode:       mode,
			CurrentVPN: current,
			WAN:        wanCandidate,
			VPNs:       candidates,
			State:      deviceState,
		})
		plan.Devices = append(plan.Devices, DevicePlan{
			Label:         dev.Label,
			IP:            dev.IP,
			BaseInterface: dev.BaseInterface,
			CurrentMode:   mode,
			CurrentVPN:    current,
			CurrentSource: source,
			Decision:      res,
		})
	}
	return plan
}

func currentForDevice(dev Device) (decision.Mode, string, string) {
	rules := append([]iprule.Rule(nil), dev.MatchingRules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].Priority < rules[j].Priority })
	for _, rule := range rules {
		table := strings.ToLower(rule.Table)
		if strings.HasPrefix(table, "wgc") {
			return decision.ModeVPN, table, fmt.Sprintf("ip_rule:%d", rule.Priority)
		}
		if table == "main" {
			return decision.ModeWAN, "", fmt.Sprintf("ip_rule:%d", rule.Priority)
		}
	}
	base := strings.ToLower(dev.BaseInterface)
	if strings.HasPrefix(base, "wgc") {
		return decision.ModeVPN, base, "vpn_director_base"
	}
	return decision.ModeWAN, "", "vpn_director_base"
}
