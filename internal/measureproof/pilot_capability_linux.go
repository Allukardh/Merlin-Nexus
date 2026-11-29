//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"syscall"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// RunPilotCapability is the only exported native pilot diagnostic. It never
// invokes the cycle, ledger, rule writer, capture or recovery path.
func RunPilotCapability(ctx context.Context) (PilotCapabilityReport, error) {
	return capabilityReport(ctx, auditNativePilot, func(ctx context.Context) string {
		e := probeNativePacketCapability(ctx)
		switch {
		case e == nil:
			return "verified"
		case ctx.Err() != nil:
			return "canceled"
		case errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES):
			return "permission_denied"
		case errors.Is(e, syscall.EAFNOSUPPORT) || errors.Is(e, syscall.EPROTONOSUPPORT):
			return "unsupported"
		default:
			return "subsystem_or_readback_unverified"
		}
	})
}

// RunPilotFirewallDiagnostic observes only loaded IPv6 tables and match
// registration. It never invokes a rule mutator, socket or controller.
func RunPilotFirewallDiagnostic(ctx context.Context) (PilotFirewallReport, error) {
	return pilotFirewallReport(ctx, systemio.R4PilotRunner{})
}
