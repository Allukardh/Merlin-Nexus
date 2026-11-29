//go:build !linux || (!amd64 && !arm64)

package measureproof

import "context"

func RunPilotCapability(ctx context.Context) (PilotCapabilityReport, error) {
	return PilotCapabilityReport{Scope: "wgc1/cloudflare; passive baseline and protocol-zero socket only", Baseline: "not_run", PacketSocket: "not_run", PacketIssue: "unsupported"}, errPilotCapability
}

func RunDormantCalibration(ctx context.Context) (DormantCalibrationReport, error) {
	return DormantCalibrationReport{PPP0: "unsupported", WGC1: "unsupported"}, errDormantCalibration
}

// No native firewall diagnostic on unsupported platforms.
func RunPilotFirewallDiagnostic(ctx context.Context) (PilotFirewallReport, error) {
	out := newPilotFirewallReport()
	out.Listing, out.Matches = "unsupported", "unsupported"
	return out, errPilotFirewallDiagnostic
}
