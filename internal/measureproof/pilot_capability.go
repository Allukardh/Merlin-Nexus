package measureproof

import (
	"context"
	"errors"
	"time"
)

// PilotCapabilityReport is deliberately not an admission token. No raw native
// rows, addresses, keys, fingerprints, or operating-system errors are exported.
type PilotCapabilityReport struct {
	Scope         string `json:"scope"`
	Baseline      string `json:"baseline"`
	BaselineIssue string `json:"baseline_issue,omitempty"`
	PacketSocket  string `json:"packet_socket"`
	PacketIssue   string `json:"packet_issue,omitempty"`
}

var errPilotCapability = errors.New("pilot capability not fully verified; inspect diagnostic status")

func capabilityReport(ctx context.Context, audit func(context.Context) (pilotAudit, error), packet func(context.Context) string) (PilotCapabilityReport, error) {
	out := PilotCapabilityReport{Scope: "wgc1/cloudflare; passive baseline and protocol-zero socket only", Baseline: "not_run", PacketSocket: "not_run"}
	if ctx.Err() != nil || audit == nil || packet == nil {
		return out, errPilotCapability
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	a, e := audit(ctx)
	if e == nil && a.digest != ([32]byte{}) && !a.at.IsZero() && ctx.Err() == nil {
		out.Baseline = "verified"
	} else {
		out.Baseline = "not_verified"
		out.BaselineIssue = "incomplete_or_changed"
		// Only exact, closed collector labels can leave this boundary.
		if e != nil {
			for _, stage := range []string{"IPv6 firewall table inventory", "IPv4 firewall table inventory", "native environment", "local IPv6 table", "IPv6 firewall nat", "IPv6 firewall security", "baseline route lookup 0", "baseline route lookup 0x40000000", "baseline route lookup 0x40000001", "baseline route identity 0", "baseline route identity 0x40000000", "baseline route identity 0x40000001", "IPv6 rule baseline", "IPv6 firewall table inventory changed", "IPv4 firewall table inventory changed"} {
				if e.Error() == errPilotAudit.Error()+": "+stage {
					out.BaselineIssue = stage
					break
				}
			}
		}
	}
	// Independent capability observation remains useful even if baseline failed.
	if ctx.Err() == nil {
		result := packet(ctx)
		if result == "verified" && ctx.Err() == nil {
			out.PacketSocket = "verified"
		} else {
			out.PacketSocket = "not_verified"
			switch result {
			case "permission_denied", "unsupported", "subsystem_or_readback_unverified", "canceled":
				out.PacketIssue = result
			default:
				out.PacketIssue = "unverified"
			}
		}
	}
	if out.Baseline != "verified" || out.PacketSocket != "verified" || ctx.Err() != nil {
		return out, errPilotCapability
	}
	return out, nil
}
