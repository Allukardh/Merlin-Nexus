package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type fakeSocket struct {
	c      cycleCell
	src    netip.Addr
	events []string
	status TCPStatus
	fault  string
	cancel context.CancelFunc
	reads  int
}

func (s *fakeSocket) prepare(c cycleCell, src netip.Addr) error {
	s.events = append(s.events, "prepare")
	if c != s.c || src != s.src || s.fault == "prepare" {
		return errors.New("prepare")
	}
	return nil
}
func (s *fakeSocket) identity() (socketIdentity, error) {
	s.events = append(s.events, "identity")
	s.reads++
	v := socketIdentity{s.c.iface, 17, s.c.mark, netip.AddrPortFrom(s.src, 40000), netip.AddrPort{}, true}
	if s.reads == 2 && s.status == TCPConnected {
		v.peer = s.c.target
	}
	switch s.fault {
	case "source":
		v.source = netip.MustParseAddrPort("[2001:db8::3]:40000")
	case "mark":
		v.mark ^= 1
	case "device":
		v.device = "wrong"
	case "index":
		v.index++
	case "dual":
		v.ipv6Only = false
	case "identity":
		return v, errors.New("identity")
	case "port":
		if s.reads == 2 {
			v.source = netip.AddrPortFrom(s.src, 40001)
		}
	case "peer":
		if s.reads == 2 {
			v.peer = netip.MustParseAddrPort("[2001:db8::4]:443")
		}
	case "preconnected":
		v.peer = s.c.target
	case "postindex":
		if s.reads == 2 {
			v.index++
		}
	}
	return v, nil
}
func (s *fakeSocket) connect(_ context.Context, target netip.AddrPort, budget time.Duration) (TCPStatus, error) {
	s.events = append(s.events, "connect")
	if target != s.c.target || budget != socketBudget || s.fault == "connect" {
		return TCPUnknown, errors.New("connect")
	}
	if s.fault == "cancel" {
		s.cancel()
	}
	return s.status, nil
}
func (s *fakeSocket) close() error {
	s.events = append(s.events, "close")
	if s.fault == "close" {
		return errors.New("close")
	}
	return nil
}
func TestSocketProof(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for _, endpoint := range []string{"cloudflare", "google"} {
			for _, status := range []TCPStatus{TCPConnected, TCPRefused, TCPTimeout} {
				c, _ := makeCycleCell(iface, endpoint)
				src := netip.MustParseAddr("2001:db8::2")
				s := &fakeSocket{c: c, src: src, status: status}
				out, e := proveSocket(context.Background(), func() (cellSocket, error) { return s, nil }, c, src, 17, cycleTestClock())
				if e != nil || out != (cycleDial{c, src, 17, status, time.Millisecond}) || !slices.Equal(s.events, []string{"prepare", "identity", "connect", "identity", "close"}) {
					t.Fatal(out, e, s.events)
				}
			}
		}
	}
}
func TestSocketProofFailures(t *testing.T) {
	for _, fault := range []string{"prepare", "source", "mark", "device", "index", "dual", "identity", "port", "peer", "preconnected", "postindex", "connect", "cancel", "close"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c, _ := makeCycleCell("wgc1", "google")
			src := netip.MustParseAddr("2001:db8::2")
			s := &fakeSocket{c: c, src: src, status: TCPConnected, fault: fault, cancel: cancel}
			out, e := proveSocket(ctx, func() (cellSocket, error) { return s, nil }, c, src, 17, cycleTestClock())
			want := errSocketProof
			if fault == "close" {
				want = errSocketUncertain
			}
			if out != (cycleDial{}) || !errors.Is(e, want) || s.events[len(s.events)-1] != "close" {
				t.Fatal(out, e, s.events)
			}
			n := 0
			for _, v := range s.events {
				if v == "close" {
					n++
				}
			}
			if n != 1 {
				t.Fatal(s.events)
			}
			if slices.Contains([]string{"prepare", "source", "mark", "device", "index", "dual", "identity", "preconnected"}, fault) && slices.Contains(s.events, "connect") {
				t.Fatal("dial before proof")
			}
		})
	}
}
func TestSocketProofScope(t *testing.T) {
	c, _ := makeCycleCell("wgc1", "google")
	c.mark = 0
	src := netip.MustParseAddr("2001:db8::2")
	if _, e := proveSocket(context.Background(), func() (cellSocket, error) { t.Fatal("socket opened"); return nil, nil }, c, src, 17, cycleTestClock()); e == nil {
		t.Fatal("invalid cell accepted")
	}
}
