package measureproof

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

var errObserverPreflight = errors.New("unmarked observer preflight incomplete")

// ObserverPreflightReport describes the route evidence for the fixed
// wgc1/Cloudflare scope. It contains no raw addresses, indexes or command output.
type ObserverPreflightReport struct {
	Ready            bool        `json:"ready"`
	AddressInventory string      `json:"address_inventory"`
	BoundLookup      string      `json:"unmarked_bound_lookup"`
	UnboundLookup    string      `json:"unmarked_unbound_lookup"`
	TunnelTable      TableStatus `json:"wgc1_table"`
}

// RunObserverPreflight reads native IPv6 metadata only.
func RunObserverPreflight(ctx context.Context) (ObserverPreflightReport, error) {
	return inspectObserverPreflight(ctx, systemio.R4PilotRunner{})
}

func inspectObserverPreflight(ctx context.Context, runner EnvironmentReader) (ObserverPreflightReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cell, _ := makeCycleCell("wgc1", "cloudflare")
	target := cell.target.Addr()
	out := ObserverPreflightReport{AddressInventory: "not_run", BoundLookup: "not_run", UnboundLookup: "not_run", TunnelTable: TableUnknown}
	source := cycleCaptureReader{EnvironmentReader: runner, iface: cell.iface}
	if ctx.Err() == nil {
		_, err := source.Run(ctx, "ip", "-6", "addr", "show", "dev", cell.iface)
		switch {
		case err != nil:
			out.AddressInventory = "read_failed"
		case source.index == 0 || source.index > math.MaxInt32 || !publicTarget(source.source) || source.source == target:
			out.AddressInventory = "identity_or_source_unverified"
		default:
			out.AddressInventory = "verified"
		}
	}

	if ctx.Err() == nil {
		raw, err := runner.Run(ctx, "ip", "-6", "route", "get", target.String(), "mark", "0", "oif", cell.iface)
		addr, ok := cycleRouteSource(raw, target, cell.iface, 0)
		switch {
		case err != nil:
			out.BoundLookup = "read_failed"
		case !ok:
			out.BoundLookup = "route_unverified"
		case out.AddressInventory != "verified":
			out.BoundLookup = "source_comparison_unavailable"
		case addr != source.source:
			out.BoundLookup = "source_mismatch"
		default:
			out.BoundLookup = "verified"
		}
		// Freeze the original G5-P3 gate before independent context reads.
		out.Ready = out.BoundLookup == "verified" && ctx.Err() == nil
	}
	if ctx.Err() == nil {
		raw, err := runner.Run(ctx, "ip", "-6", "route", "get", target.String(), "mark", "0")
		switch {
		case err != nil:
			out.UnboundLookup = "read_failed"
		default:
			out.UnboundLookup = "route_unverified"
			if _, ok := cycleRouteSource(raw, target, "ppp0", 0); ok {
				out.UnboundLookup = "ppp0"
			} else if _, ok := cycleRouteSource(raw, target, cell.iface, 0); ok {
				out.UnboundLookup = "wgc1"
			}
		}
	}
	if ctx.Err() == nil {
		raw, err := runner.Run(ctx, "ip", "-6", "route", "show", "table", cell.iface)
		out.TunnelTable = TargetTable(raw, err == nil, cell.iface, target).Status
	}
	if !out.Ready {
		return out, errObserverPreflight
	}
	return out, nil
}
