//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"
)

type windowFake struct {
	path      pilotPath
	index     int
	header    [pilotHeaderBytes]byte
	events    *[]string
	fault     string
	remaining int
	count     uint32
	closed    bool
}

func (s *windowFake) step(op string) error {
	v := fmt.Sprintf("%s%d", op, s.path)
	*s.events = append(*s.events, v)
	if s.fault == v {
		return errPilotWindow
	}
	return nil
}
func (s *windowFake) activate() error { return s.step("activate") }
func (s *windowFake) stop() error     { return s.step("stop") }
func (s *windowFake) receive() (pilotPacketMeta, [pilotHeaderBytes]byte, bool, error) {
	e := s.step("receive")
	if e != nil || s.remaining == 0 {
		return pilotPacketMeta{}, [pilotHeaderBytes]byte{}, false, e
	}
	s.remaining--
	return pilotPacketMeta{s.index, pilotEtherIPv6, pilotPacketOutgoing}, s.header, true, nil
}
func (s *windowFake) stats() pilotFinalStats {
	e := s.step("stats")
	return pilotFinalStats{s.index, s.count, 0, e == nil}
}
func (s *windowFake) close() error {
	if s.closed {
		panic("double close")
	}
	s.closed = true
	return s.step("close")
}

func TestPilotWindowLifecycle(t *testing.T) {
	for _, fault := range []string{"", "open0", "open1", "activate0", "activate1", "experiment", "stop0", "stop1", "receive0", "receive1", "stats0", "stats1", "close0", "close1", "cancel", "deadline"} {
		t.Run(fault, func(t *testing.T) {
			o, forward, _, start := observerFixture(t)
			now := start
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var events []string
			var made []*windowFake
			calls := 0
			open := func(p pilotPath, tuple pilotPacketTuple, index int) (pilotWindowSocket, error) {
				if tuple != o.tuple || index != o.indexes[p] {
					t.Fatal("identity")
				}
				v := fmt.Sprintf("open%d", p)
				events = append(events, v)
				s := &windowFake{path: p, index: index, events: &events, fault: fault, remaining: 1, count: 1}
				copy(s.header[:], forward)
				made = append(made, s)
				if fault == v {
					return s, errPilotWindow
				}
				return s, nil
			}
			r, e := runPilotWindow(ctx, o.tuple, o.indexes, func() time.Time { return now }, open, func(context.Context) error {
				calls++
				events = append(events, "experiment")
				now = now.Add(time.Second)
				switch fault {
				case "experiment":
					return errPilotWindow
				case "cancel":
					cancel()
				case "deadline":
					now = start.Add(11 * time.Second)
				}
				return nil
			})
			if (fault == "") != (e == nil) || r.Complete != (fault == "") {
				t.Fatal(r, e, events)
			}
			for _, s := range made {
				if !s.closed {
					t.Fatal("leaked socket", events)
				}
			}
			early := fault == "open0" || fault == "open1" || fault == "activate0" || fault == "activate1"
			if early && calls != 0 || !early && calls != 1 {
				t.Fatal(calls, events)
			}
			if fault == "" {
				want := []string{"open0", "open1", "activate0", "activate1", "experiment", "stop0", "stop1", "receive0", "receive0", "stats0", "receive1", "receive1", "stats1", "close0", "close1"}
				if !slices.Equal(events, want) || r.WAN.Out.SYN != 1 || r.Tunnel.Out.SYN != 1 {
					t.Fatal(r, events)
				}
			}
			if fault == "experiment" && (r.WAN.Out.SYN != 1 || r.Tunnel.Out.SYN != 1) {
				t.Fatal("lost observations", r)
			}
			if fault == "stop0" && (slices.Contains(events, "receive0") || r.Tunnel.Out.SYN != 1) {
				t.Fatal(r, events)
			}
			if fault == "activate1" && (!slices.Contains(events, "stop0") || slices.Contains(events, "stop1")) {
				t.Fatal(events)
			}
			if e != nil && !errors.Is(e, errPilotWindow) {
				t.Fatal(e)
			}
		})
	}
}

func TestPilotWindowPanicCloses(t *testing.T) {
	o, _, _, start := observerFixture(t)
	var events []string
	var made []*windowFake
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("panic not propagated")
			}
		}()
		_, _ = runPilotWindow(context.Background(), o.tuple, o.indexes, func() time.Time { return start }, func(p pilotPath, _ pilotPacketTuple, index int) (pilotWindowSocket, error) {
			s := &windowFake{path: p, index: index, events: &events}
			made = append(made, s)
			return s, nil
		}, func(context.Context) error { panic("test only") })
	}()
	if len(made) != 2 || !made[0].closed || !made[1].closed {
		t.Fatal("panic leaked socket", events)
	}
}
