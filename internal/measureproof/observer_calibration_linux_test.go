//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

type calibrationFixture struct {
	t       *testing.T
	fault   string
	events  []string
	reads   int
	now     time.Time
	bound   socketIdentity
	packets int
}

func (f *calibrationFixture) Run(_ context.Context, name string, args ...string) (string, error) {
	f.t.Helper()
	if name == "ip" && slices.Equal(args, []string{"-6", "addr", "show", "dev", "wgc1"}) {
		return "7: wgc1: <UP> mtu 1420\n inet6 2001:db8::1234/64 scope global\n", nil
	}
	if name != "ip" || !slices.Equal(args, []string{"-6", "route", "get", "2606:4700:4700::1111", "mark", "0", "oif", "wgc1"}) {
		f.t.Fatalf("unexpected read %s %v", name, args)
	}
	f.reads++
	if f.fault == "no_route" || f.fault == "changed_route" && f.reads == 2 {
		return "2606:4700:4700::1111 dev ppp0 src 2001:db8::1234", nil
	}
	return "2606:4700:4700::1111 dev wgc1 src 2001:db8::1234", nil
}

func (f *calibrationFixture) prepare(c cycleCell, src netip.Addr) error {
	if c != calibrationCell() || src.String() != "2001:db8::1234" {
		f.t.Fatal(c, src)
	}
	f.bound = socketIdentity{device: "wgc1", index: 7, source: netip.AddrPortFrom(src, 54321), ipv6Only: true}
	if f.fault == "marked_socket" {
		f.bound.mark = 1
	}
	f.events = append(f.events, "tcp_prepare")
	return nil
}

func (f *calibrationFixture) identity() (socketIdentity, error) { return f.bound, nil }

func (f *calibrationFixture) connect(_ context.Context, target netip.AddrPort, budget time.Duration) (TCPStatus, error) {
	if target != pilotPacketTarget || budget != socketBudget {
		f.t.Fatal(target, budget)
	}
	f.events = append(f.events, "connect")
	f.now = f.now.Add(time.Millisecond)
	if f.fault == "connect_timeout" {
		return TCPTimeout, nil
	}
	f.bound.peer = target
	return TCPConnected, nil
}
func (f *calibrationFixture) close() error {
	f.events = append(f.events, "tcp_close")
	if f.fault == "tcp_close" {
		return errors.New("private kernel detail")
	}
	return nil
}

type calibrationPackets struct{ f *calibrationFixture }

func (s calibrationPackets) activate() error {
	s.f.events = append(s.f.events, "packet_activate")
	if s.f.fault == "activation" {
		return errPilotWindow
	}
	return nil
}
func (s calibrationPackets) stop() error {
	s.f.events = append(s.f.events, "packet_stop")
	if s.f.fault == "stop" {
		return errPilotWindow
	}
	return nil
}
func (s calibrationPackets) receive() (pilotPacketMeta, [pilotHeaderBytes]byte, bool, error) {
	f := s.f
	var b [pilotHeaderBytes]byte
	if f.packets == 2 || f.fault == "missing_synack" && f.packets == 1 {
		return pilotPacketMeta{}, b, false, nil
	}
	f.packets++
	a, z := f.bound.source, pilotPacketTarget
	kind, flags := uint8(pilotPacketOutgoing), byte(2)
	if f.packets == 2 {
		a, z = z, a
		kind, flags = pilotPacketHost, 0x12
		if f.fault == "bad_direction" {
			kind = pilotPacketOutgoing
		}
	}
	copy(b[:], syntheticPilotPacket(a, z))
	b[53] = flags
	return pilotPacketMeta{7, pilotEtherIPv6, kind}, b, true, nil
}
func (s calibrationPackets) stats() pilotFinalStats {
	drops := uint32(0)
	if s.f.fault == "drops" {
		drops = 1
	}
	return pilotFinalStats{7, uint32(s.f.packets), drops, true}
}
func (s calibrationPackets) close() error {
	s.f.events = append(s.f.events, "packet_close")
	return nil
}

func TestObserverCalibration(t *testing.T) {
	for _, tc := range []struct {
		fault, issue string
		invoked      bool
	}{
		{"", "", true},
		{"no_route", "unmarked_route_unverified", false},
		{"changed_route", "unmarked_route_changed", false},
		{"marked_socket", "tcp_identity", false},
		{"activation", "socket_activate", false},
		{"connect_timeout", "tcp_timeout", true},
		{"tcp_close", "tcp_close", true},
		{"stop", "socket_stop", true},
		{"drops", "packet_loss", true},
		{"bad_direction", "header_or_direction", true},
		{"missing_synack", "handshake_not_observed", true},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			f := &calibrationFixture{t: t, fault: tc.fault, now: time.Unix(1000, 0)}
			out, err := observeCalibration(context.Background(), f, func() (cellSocket, error) { return f, nil }, func(path pilotPath, tuple pilotPacketTuple, index int) (pilotWindowSocket, error) {
				if path != pilotTunnel || tuple.local != f.bound.source || index != 7 {
					t.Fatal(path, tuple, index)
				}
				return calibrationPackets{f}, nil
			}, func() time.Time {
				f.now = f.now.Add(time.Millisecond)
				return f.now
			})
			if out.Issue != tc.issue || out.Complete != (err == nil) || (err == nil) != (tc.issue == "") || out.ConnectInvoked != tc.invoked {
				t.Fatal(out, err, f.events)
			}
			if tc.fault == "no_route" && len(f.events) != 0 {
				t.Fatal("opened socket after failed preflight", f.events)
			}
			if tc.invoked && !slices.Equal(f.events, []string{"tcp_prepare", "packet_activate", "connect", "tcp_close", "packet_stop", "packet_close"}) {
				t.Fatal(f.events)
			}
			if out.Complete && (!out.Connected || out.OutgoingSYN != 1 || out.IncomingSYNACK != 1 || out.Observed != 2 || out.KernelPackets != 2 || !out.StatsVerified) {
				t.Fatal(out)
			}
		})
	}
}

func TestObserverCalibrationSocketAdmission(t *testing.T) {
	s := &linuxCellSocket{calibration: true}
	exact := calibrationCell()
	marked := exact
	marked.mark = 0x40000000
	wan, _ := makeCycleCell("ppp0", "cloudflare")
	if !s.admits(exact) || s.admits(marked) || s.admits(wan) || (&linuxCellSocket{}).admits(exact) {
		t.Fatal("calibration cell must be exact and isolated from normal cycles")
	}
}
