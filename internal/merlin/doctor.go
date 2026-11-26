package merlin

import (
	"context"
	"fmt"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type Doctor struct {
	OK     bool    `json:"ok"`
	Checks []Check `json:"checks"`
}

func Diagnose(ctx context.Context, runner systemio.Runner, files systemio.FileReader, profile config.Profile, nowUnix int64) Doctor {
	plan := BuildPlan(ctx, runner, files, profile, nowUnix)
	snap := plan.Inspection
	checks := []Check{
		{Name: "vpn_director", OK: snap.VPNDirectorPath != "" && len(snap.VPNDirector) > 0, Detail: snap.VPNDirectorPath},
		{Name: "managed_devices", OK: len(snap.ManagedDevices) > 0, Detail: fmt.Sprintf("%d devices", len(snap.ManagedDevices))},
		{Name: "ip_rules", OK: len(snap.IPRules) > 0, Detail: fmt.Sprintf("%d rules", len(snap.IPRules))},
		{Name: "wireguard_clients", OK: len(snap.WireGuard) > 0, Detail: fmt.Sprintf("%d wgc interfaces", len(snap.WireGuard))},
		{Name: "wan_interface", OK: snap.WANInterface != "", Detail: snap.WANInterface},
		{Name: "wan_probe", OK: plan.WAN.Available, Detail: metricDetail(plan.WAN)},
	}
	defaultFound := false
	defaultHealthy := false
	for _, wg := range snap.WireGuard {
		if wg.Name == strings.ToLower(profile.DefaultVPN) {
			defaultFound = true
			break
		}
	}
	for _, metric := range plan.VPNs {
		if metric.Name == strings.ToLower(profile.DefaultVPN) && metric.Available {
			defaultHealthy = true
			break
		}
	}
	checks = append(checks,
		Check{Name: "default_vpn_present", OK: defaultFound, Detail: profile.DefaultVPN},
		Check{Name: "default_vpn_probe", OK: defaultHealthy, Detail: profile.DefaultVPN},
	)

	d := Doctor{OK: true, Checks: checks}
	for _, c := range checks {
		if !c.OK {
			d.OK = false
			break
		}
	}
	return d
}

func metricDetail(m Metric) string {
	if m.Available {
		return fmt.Sprintf("score=%.2f", m.Score)
	}
	return m.Error
}
