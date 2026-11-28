//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"time"
)

// No caller outside the package can invoke this physical adapter. Future
// physical admission must separately validate native preflight and approval.
func runNativeCycle(ctx context.Context, iface, endpoint string) (BoundTCP, error) {
	c, ok := makeCycleCell(iface, endpoint)
	if !ok {
		return BoundTCP{}, errCycleIncomplete
	}
	if !nativeCellAdmitted(c) {
		// Refuse before filesystem, native policy or socket side effects.
		return BoundTCP{}, errNativeResidualGate
	}
	return runLockedCycle(ctx, "/tmp/nexus", iface, endpoint, nativeRulePort{}, openLinuxCellSocket, time.Now)
}
