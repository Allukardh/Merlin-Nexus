//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"math"
	"net/netip"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

func calibrationCell() cycleCell {
	return cycleCell{iface: pilotPathName(pilotTunnel), target: pilotPacketTarget}
}

type calibrationPath struct {
	source netip.Addr
	index  uint32
}

func readCalibrationPath(ctx context.Context, runner EnvironmentReader) calibrationPath {
	c := calibrationCell()
	source := cycleCaptureReader{EnvironmentReader: runner, iface: c.iface}
	if _, err := source.Run(ctx, "ip", "-6", "addr", "show", "dev", c.iface); err != nil ||
		source.index == 0 || source.index > math.MaxInt32 || !publicTarget(source.source) || source.source == c.target.Addr() {
		return calibrationPath{}
	}
	raw, err := runner.Run(ctx, "ip", "-6", "route", "get", c.target.Addr().String(), "mark", "0", "oif", c.iface)
	addr, ok := cycleRouteSource(raw, c.target.Addr(), c.iface, 0)
	if err != nil || !ok || addr != source.source || ctx.Err() != nil {
		return calibrationPath{}
	}
	return calibrationPath{source.source, source.index}
}

// RunObserverCalibration measures one router-originated TCP handshake on the
// native unmarked wgc1 path. No application write or policy mutation is used.
func RunObserverCalibration(ctx context.Context) (ObserverCalibrationReport, error) {
	return observeCalibration(ctx, systemio.R4PilotRunner{}, openCalibrationTCP, openNativePilotWindowSocket, time.Now)
}

func observeCalibration(ctx context.Context, runner EnvironmentReader, openTCP socketOpen, openPacket pilotWindowOpen, clock func() time.Time) (out ObserverCalibrationReport, err error) {
	ctx, cancel := context.WithTimeout(ctx, pilotObservationMaxSpan)
	defer cancel()
	fail := func(issue string) {
		if out.Issue == "" {
			out.Issue = issue
		}
		err = errObserverCalibration
	}
	path := readCalibrationPath(ctx, runner)
	if path.index == 0 {
		fail("unmarked_route_unverified")
		return
	}
	cell := calibrationCell()
	tcp, openErr := openTCP()
	closeTCP := func() {
		if tcp == nil {
			return
		}
		owned := tcp
		tcp = nil
		if owned.close() != nil {
			out.Complete = false
			fail("tcp_close")
		}
	}
	defer closeTCP()
	if openErr != nil || tcp == nil || ctx.Err() != nil || tcp.prepare(cell, path.source) != nil {
		fail("tcp_prepare")
		return
	}
	before, readErr := tcp.identity()
	tuple := pilotPacketTuple{before.source}
	if readErr != nil || !socketMatches(before, cell, path.source, path.index) || before.peer.IsValid() || !tuple.valid() {
		fail("tcp_identity")
		return
	}
	obs, windowErr := runScopedPilotWindow(ctx, tuple, [2]int{0, int(path.index)}, clock, openPacket, func(window context.Context) error {
		defer closeTCP()
		if readCalibrationPath(window, runner) != path {
			fail("unmarked_route_changed")
			return err
		}
		current, e := tcp.identity()
		if e != nil || current != before || window.Err() != nil {
			fail("tcp_identity")
			return err
		}
		out.ConnectInvoked = true
		status, e := tcp.connect(window, cell.target, socketBudget)
		if e != nil || status != TCPConnected {
			switch status {
			case TCPTimeout:
				fail("tcp_timeout")
			case TCPRefused:
				fail("tcp_refused")
			default:
				fail("tcp_connect")
			}
			return err
		}
		after, e := tcp.identity()
		beforePeer := before
		beforePeer.peer = cell.target
		if e != nil || after != beforePeer || window.Err() != nil {
			fail("tcp_identity")
			return err
		}
		out.Connected = true
		return nil
	})
	tunnel := obs.Tunnel
	out.OutgoingSYN, out.IncomingSYNACK = tunnel.Out.SYN, tunnel.In.SYNACK
	out.Observed = tunnel.Out.Packets + tunnel.In.Packets
	out.KernelPackets, out.KernelDrops, out.StatsVerified = tunnel.KernelPackets, tunnel.KernelDrops, tunnel.StatsVerified
	if windowErr != nil {
		fail(obs.Issue)
	} else if out.OutgoingSYN == 0 || out.IncomingSYNACK == 0 {
		fail("handshake_not_observed")
	}
	out.Complete = err == nil
	return
}
