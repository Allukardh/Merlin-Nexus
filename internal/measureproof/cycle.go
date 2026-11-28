package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// R4-E is a private orchestration contract, with no native writer or dialer.
// Only same-package trusted adapters may implement it. No report/JSON input.
type cycleCell struct {
	iface  string
	target netip.AddrPort
	mark   uint32
}

func makeCycleCell(iface, endpoint string) (cycleCell, bool) {
	if !knownInterface(iface) {
		return cycleCell{}, false
	}
	var addr string
	switch endpoint {
	case "cloudflare":
		addr = "2606:4700:4700::1111"
	case "google":
		addr = "2001:4860:4860::8888"
	default:
		return cycleCell{}, false
	}
	c := cycleCell{iface, netip.AddrPortFrom(netip.MustParseAddr(addr), 443), 0}
	if iface != "ppp0" {
		c.mark = 0x40000000
	}
	return c, true
}

// Receipt must be produced from the same actual socket, including source,
// interface index, mark, destination, and confirmed close. An adapter must
// return error on setup/readback/close failure or uncertain ownership.
// A receipt is not a capability authenticated against hostile Go code.
type cycleDial struct {
	cell    cycleCell
	source  netip.Addr
	ifindex uint32
	status  TCPStatus
	elapsed time.Duration
}

type cycleDriver interface {
	EnvironmentReader
	// stage must install the exact guard first, prove the blocked lookup,
	// then install the exact lookup rule. Keep per-operation ownership receipts.
	stage(context.Context, cycleCell) error
	// restore must be idempotent, remove only this transaction's owned lookup
	// then guard, refuse uncertain/foreign objects, even after failed stage.
	restore(context.Context, cycleCell) error
	// dial is exactly one bound marked TCP6 attempt, no retry or payload.
	dial(context.Context, cycleCell, netip.Addr, uint32) (cycleDial, error)
}

var errCycleIncomplete = errors.New("measurement cycle incomplete; no evidence")
var errCycleUncertain = errors.New("measurement baseline/rollback uncertain; stop batch")

// Capture the selected source inventory from the SAME read fingerprinted by
// ReadEnvironment; do not perform a second address read or retain raw data.
type cycleCaptureReader struct {
	EnvironmentReader
	iface  string
	source netip.Addr
	index  uint32
}

func (r *cycleCaptureReader) Run(ctx context.Context, name string, args ...string) (string, error) {
	s, e := r.EnvironmentReader.Run(ctx, name, args...)
	if e == nil && validRead(NativeRead{true, s}) && name == "ip" && slices.Equal(args, []string{"-6", "addr", "show", "dev", r.iface}) {
		r.source = netip.Addr{}
		r.index = 0
		if index, ok := nativeAddressIndex(s, r.iface); ok {
			for _, row := range nativeRows(s) {
				f := strings.Fields(row)
				if len(f) >= 4 && f[0] == "inet6" && f[2] == "scope" && f[3] == "global" {
					p, e := netip.ParsePrefix(f[1])
					if e == nil {
						r.source = p.Addr()
						r.index = index
					}
				}
			}
		}
	}
	return s, e
}
func captureCycle(ctx context.Context, d cycleDriver, c cycleCell, clock func() time.Time) (Environment, netip.Addr, uint32, error) {
	r := &cycleCaptureReader{EnvironmentReader: d, iface: c.iface}
	env, e := readEnvironment(ctx, r, c.iface, c.target, clock)
	if e != nil || !publicTarget(r.source) || r.index == 0 {
		return Environment{}, netip.Addr{}, 0, errCycleIncomplete
	}
	return env, r.source, r.index, nil
}

func cyclePolicyOK(raw string, c cycleCell) bool {
	rows := []string{"0: from all lookup local"}
	if c.mark != 0 {
		p := "from all to " + c.target.Addr().String() + " fwmark 0x40000000 iif lo "
		rows = append(rows, "10000: "+p+"lookup "+c.iface, "10001: "+p+"prohibit")
	}
	return slices.Equal(nativeRows(raw), append(rows, "32766: from all lookup main"))
}

// Parse a conservative single route-get result. A selected source is required;
// unknown attributes, duplicate fields and negative routes are not evidence.
func cycleRouteSource(raw string, target netip.Addr, iface string, mark uint32) (netip.Addr, bool) {
	if !validRead(NativeRead{true, raw}) {
		return netip.Addr{}, false
	}
	rows := nativeRows(raw)
	if len(rows) == 0 || len(rows) > 2 || len(rows) == 2 && rows[1] != "cache" {
		return netip.Addr{}, false
	}
	f := strings.Fields(rows[0])
	if len(f) < 5 || f[0] != target.String() {
		return netip.Addr{}, false
	}
	seen := map[string]bool{}
	var src netip.Addr
	dev := ""
	for i := 1; i < len(f); i++ {
		k := f[i]
		if seen[k] || i+1 >= len(f) {
			return netip.Addr{}, false
		}
		seen[k] = true
		i++
		v := f[i]
		switch k {
		case "dev":
			dev = v
		case "src":
			a, e := netip.ParseAddr(v)
			if e != nil || !publicTarget(a) {
				return netip.Addr{}, false
			}
			src = a
		case "via", "from":
			a, e := netip.ParseAddr(v)
			if e != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || k == "from" && !a.IsUnspecified() {
				return netip.Addr{}, false
			}
		case "metric", "uid", "mtu":
			if _, e := strconv.ParseUint(v, 10, 32); e != nil {
				return netip.Addr{}, false
			}
		case "mark":
			n, e := strconv.ParseUint(v, 0, 32)
			if e != nil || uint32(n) != mark {
				return netip.Addr{}, false
			}
		case "table", "proto":
			if !validDevice(v) {
				return netip.Addr{}, false
			}
		case "pref":
			if v != "low" && v != "medium" && v != "high" {
				return netip.Addr{}, false
			}
		default:
			return netip.Addr{}, false
		}
	}
	return src, dev == iface && src.IsValid()
}
func cycleRoute(ctx context.Context, d cycleDriver, c cycleCell, iface string, mark uint32, bound bool) (netip.Addr, bool) {
	if ctx.Err() != nil {
		return netip.Addr{}, false
	}
	m := "0"
	if mark != 0 {
		m = "0x40000000"
	}
	args := []string{"-6", "route", "get", c.target.Addr().String(), "mark", m}
	if bound {
		args = append(args, "oif", iface)
	}
	s, e := d.Run(ctx, "ip", args...)
	if e != nil || ctx.Err() != nil {
		return netip.Addr{}, false
	}
	return cycleRouteSource(s, c.target.Addr(), iface, mark)
}
func cycleReadOK(ctx context.Context, d cycleDriver, name string, check func(string) bool, args ...string) bool {
	if ctx.Err() != nil {
		return false
	}
	s, e := d.Run(ctx, name, args...)
	return e == nil && ctx.Err() == nil && validRead(NativeRead{true, s}) && check(s)
}
func cycleFlight(ctx context.Context, d cycleDriver, c cycleCell, source, wan netip.Addr) bool {
	policy := func(s string) bool { return cyclePolicyOK(s, c) }
	if !cycleReadOK(ctx, d, "ip", policy, "-6", "rule", "show") || !cycleReadOK(ctx, d, "ip6tables", nativeMangle, "-t", "mangle", "-S") || !cycleReadOK(ctx, d, "iptables", nativeMangle, "-t", "mangle", "-S") || !cycleReadOK(ctx, d, "wg", nativeMarks, "show", "all", "fwmark") {
		return false
	}
	a, ok := cycleRoute(ctx, d, c, "ppp0", 0, false)
	if !ok || a != wan {
		return false
	}
	if c.mark != 0 {
		a, ok = cycleRoute(ctx, d, c, c.iface, c.mark, false)
		if !ok || a != source {
			return false
		}
	}
	a, ok = cycleRoute(ctx, d, c, c.iface, c.mark, true)
	if !ok || a != source {
		return false
	}
	return cycleReadOK(ctx, d, "ip", policy, "-6", "rule", "show")
}

// runCycle is deliberately not reachable from CLI/worker/rank. The future
// concrete adapter must own a lock and the rollback journal; no live mutation
// is implemented here. Any failure aborts admission. Detached bounded cleanup
// is attempted even if stage/dial failed or the parent context was cancelled.
func runCycle(ctx context.Context, d cycleDriver, iface, endpoint string, clock func() time.Time) (BoundTCP, error) {
	c, ok := makeCycleCell(iface, endpoint)
	if !ok || d == nil || clock == nil || ctx.Err() != nil {
		return BoundTCP{}, errCycleIncomplete
	}
	ctx, cancel := context.WithTimeout(ctx, MaxCaptureSpan)
	defer cancel()
	before, source, index, e := captureCycle(ctx, d, c, clock)
	if e != nil {
		return BoundTCP{}, errCycleIncomplete
	}
	wan, ok := cycleRoute(ctx, d, c, "ppp0", 0, false)
	if !ok || c.mark == 0 && wan != source {
		return BoundTCP{}, errCycleIncomplete
	}
	// Verify the pre-stage native baseline and that the reserved mark still
	// follows WAN; the adapter separately proves guard behavior after stage.
	if !cycleReadOK(ctx, d, "ip", nativeBaseline, "-6", "rule", "show") {
		return BoundTCP{}, errCycleIncomplete
	}
	if c.mark != 0 {
		a, ok := cycleRoute(ctx, d, c, "ppp0", c.mark, false)
		if !ok || a != wan {
			return BoundTCP{}, errCycleIncomplete
		}
	}
	var receipt cycleDial
	var observed time.Time
	var measureOK bool
	if ctx.Err() != nil {
		return BoundTCP{}, errCycleIncomplete
	}
	stageOK := true
	if c.mark != 0 {
		stageOK = d.stage(ctx, c) == nil
	}
	if stageOK && cycleFlight(ctx, d, c, source, wan) {
		start := clock()
		receipt, e = d.dial(ctx, c, source, index)
		if errors.Is(e, errSocketUncertain) {
			return BoundTCP{}, errCycleUncertain
		}
		observed = clock()
		measureOK = e == nil && ctx.Err() == nil && receipt.cell == c && receipt.source == source && receipt.ifindex == index && start.After(before.at) && observed.After(start) && receipt.elapsed >= 0 && receipt.elapsed <= observed.Sub(start) && (receipt.status == TCPConnected || receipt.status == TCPRefused || receipt.status == TCPTimeout)
		if !cycleFlight(ctx, d, c, source, wan) {
			measureOK = false
		}
	}
	// Do not use cancelled measurement context for rollback or its evidence.
	cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	restored := true
	if c.mark != 0 {
		restored = d.restore(cleanup, c) == nil && cleanup.Err() == nil
	}
	stop()
	if !restored {
		return BoundTCP{}, errCycleUncertain
	}
	post, stopPost := context.WithTimeout(context.WithoutCancel(ctx), maxNativeCapture+5*time.Second)
	defer stopPost()
	after, afterSource, afterIndex, e := captureCycle(post, d, c, clock)
	if e != nil || !sameEnvironment(before, after) || afterSource != source || afterIndex != index {
		return BoundTCP{}, errCycleUncertain
	}
	a, ok := cycleRoute(post, d, c, "ppp0", 0, false)
	if !ok || a != wan {
		return BoundTCP{}, errCycleUncertain
	}
	if c.mark != 0 {
		a, ok = cycleRoute(post, d, c, "ppp0", c.mark, false)
		if !ok || a != wan {
			return BoundTCP{}, errCycleUncertain
		}
	}
	if !cycleReadOK(post, d, "ip", nativeBaseline, "-6", "rule", "show") {
		return BoundTCP{}, errCycleUncertain
	}
	if !measureOK || ctx.Err() != nil {
		return BoundTCP{}, errCycleIncomplete
	}
	// The private coordinator derives all R4-B flags from the completed stages;
	// no externally supplied observation or boolean can enter this path.
	o := TCPObservation{Interface: c.iface, Target: c.target, Mark: c.mark, ObservedAt: observed, Table: before.table, RouteVerified: true, SocketVerified: true, PreflightPassed: true, PostflightPassed: true, BaselineRestored: true, DialInvoked: true, Status: receipt.status, ConnectElapsed: receipt.elapsed, ElapsedKnown: true}
	bound, e := BindTCP(o, before, after)
	if e != nil {
		return BoundTCP{}, errCycleIncomplete
	}
	return bound, nil
}
