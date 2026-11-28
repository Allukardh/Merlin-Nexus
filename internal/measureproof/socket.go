package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// The trusted socket adapter must read these properties from the actual FD.
// The coordinator, not the adapter, constructs the R4-E receipt.
type socketIdentity struct {
	device   string
	index    uint32
	mark     uint32
	source   netip.AddrPort
	peer     netip.AddrPort
	ipv6Only bool
}
type cellSocket interface {
	prepare(cycleCell, netip.Addr) error
	identity() (socketIdentity, error)
	// connect makes exactly one attempt and waits no longer than the budget.
	connect(context.Context, netip.AddrPort, time.Duration) (TCPStatus, error)
	close() error
}
type socketOpen func() (cellSocket, error)

var errSocketProof = errors.New("socket evidence incomplete")
var errSocketUncertain = errors.New("socket closure uncertain; retain protection")

const socketBudget = 3 * time.Second

func validSocketCell(c cycleCell) bool {
	for _, endpoint := range []string{"cloudflare", "google"} {
		if v, ok := makeCycleCell(c.iface, endpoint); ok && v == c {
			return true
		}
	}
	return false
}
func socketMatches(v socketIdentity, c cycleCell, source netip.Addr, index uint32) bool {
	return v.device == c.iface && v.index == index && v.mark == c.mark && v.ipv6Only && v.source.Addr() == source && v.source.Port() != 0
}

// No caller-supplied outcome or receipt enters this path. All paths after
// open close exactly once; uncertainty is distinct and MUST block rollback
// guard release in the eventual concrete cycle driver.
func proveSocket(ctx context.Context, open socketOpen, c cycleCell, source netip.Addr, index uint32, clock func() time.Time) (out cycleDial, err error) {
	if ctx.Err() != nil || open == nil || clock == nil || !validSocketCell(c) || !publicTarget(source) || index == 0 {
		return out, errSocketProof
	}
	s, e := open()
	if s == nil {
		return out, errSocketProof
	}
	defer func() {
		if s.close() != nil {
			out = cycleDial{}
			err = errSocketUncertain
		}
	}()
	if e != nil || ctx.Err() != nil || s.prepare(c, source) != nil {
		return out, errSocketProof
	}
	before, e := s.identity()
	if e != nil || !socketMatches(before, c, source, index) || before.peer.IsValid() || ctx.Err() != nil {
		return out, errSocketProof
	}
	start := clock()
	if start.IsZero() {
		return out, errSocketProof
	}
	status, e := s.connect(ctx, c.target, socketBudget)
	elapsed := clock().Sub(start)
	if e != nil || ctx.Err() != nil || elapsed <= 0 || elapsed > socketBudget+time.Second {
		return out, errSocketProof
	}
	after, e := s.identity()
	if e != nil || !socketMatches(after, c, source, index) || after.source != before.source || ctx.Err() != nil {
		return out, errSocketProof
	}
	switch status {
	case TCPConnected:
		if after.peer != c.target {
			return out, errSocketProof
		}
	case TCPRefused, TCPTimeout:
		if after.peer.IsValid() {
			return out, errSocketProof
		}
	default:
		return out, errSocketProof
	}
	return cycleDial{c, source, index, status, elapsed}, nil
}
