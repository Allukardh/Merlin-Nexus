//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"net"
	"net/netip"
)

// A documentation-prefix source and fixed high port are only constants in
// the existing pilot filter. Neither endpoint is assigned or contacted.
func RunDormantCalibration(ctx context.Context) (DormantCalibrationReport, error) {
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	return calibrateDormant(ctx, net.InterfaceByName, func(ctx context.Context, index int) error {
		return probeDormantPilotFilter(ctx, tuple, index)
	})
}

func calibrateDormant(ctx context.Context, lookup func(string) (*net.Interface, error), probe func(context.Context, int) error) (DormantCalibrationReport, error) {
	out := DormantCalibrationReport{PPP0: "not_run", WGC1: "not_run"}
	check := func(path pilotPath) string {
		if ctx == nil || ctx.Err() != nil {
			return "not_run"
		}
		name := pilotPathName(path)
		index := func() int {
			iface, err := lookup(name)
			if err != nil || iface == nil || iface.Name != name || iface.Flags&net.FlagUp == 0 || iface.Index <= 0 {
				return 0
			}
			return iface.Index
		}
		before := index()
		if before == 0 {
			return "interface_unverified"
		}
		if ctx.Err() != nil {
			return "not_run"
		}
		if probe(ctx, before) != nil {
			return "socket_unverified"
		}
		if index() != before {
			return "interface_unverified"
		}
		if ctx.Err() != nil {
			return "incomplete"
		}
		return "verified"
	}
	out.PPP0 = check(pilotWAN)
	out.WGC1 = check(pilotTunnel)
	if out.PPP0 != "verified" || out.WGC1 != "verified" {
		return out, errDormantCalibration
	}
	return out, nil
}
