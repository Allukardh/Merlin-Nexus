//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"time"
)

var errPilotWindow = errors.New("pilot observation window incomplete")

// Trusted private adapter contract: open prepares a fresh inactive socket
// with exact locked filter and zero stats, activate binds one interface,
// stop quiesces matching delivery, receive is nonblocking, stats consumes
// one final epoch. Close owns the descriptor even after uncertain failure.
// No measurement caller is admitted by this file.
type pilotWindowSocket interface {
	activate() error
	stop() error
	receive() (pilotPacketMeta, [pilotHeaderBytes]byte, bool, error)
	stats() pilotFinalStats
	close() error
}
type pilotWindowOpen func(pilotPath, pilotPacketTuple, int) (pilotWindowSocket, error)

// A single synchronous owner, no goroutines or background receiver. Both
// sockets are prepared before either activates, and the experiment callback
// is invoked at most once, only after both activations succeed. The callback
// and adapter must honor the deadline; context cannot interrupt a kernel
// syscall or a noncooperative caller. No claim of packet drain on the wire.
func runPilotWindow(ctx context.Context, tuple pilotPacketTuple, indexes [2]int, clock func() time.Time, open pilotWindowOpen, experiment func(context.Context) error) (pilotObservation, error) {
	if indexes[0] <= 0 {
		return pilotObservation{Issue: "window_input"}, errPilotWindow
	}
	return runScopedPilotWindow(ctx, tuple, indexes, clock, open, experiment)
}

func runScopedPilotWindow(ctx context.Context, tuple pilotPacketTuple, indexes [2]int, clock func() time.Time, open pilotWindowOpen, experiment func(context.Context) error) (pilotObservation, error) {
	if ctx.Err() != nil || clock == nil || open == nil || experiment == nil {
		return pilotObservation{Issue: "window_input"}, errPilotWindow
	}
	ctx, cancel := context.WithTimeout(ctx, pilotObservationMaxSpan)
	defer cancel()
	o := newScopedPilotObserver(tuple, indexes, clock())
	if o == nil {
		return pilotObservation{Issue: "window_input"}, errPilotWindow
	}
	var sockets [2]pilotWindowSocket
	var active, stopped [2]bool
	var stats [2]pilotFinalStats
	issue := ""
	fail := func(s string) {
		if issue == "" {
			issue = s
		}
	}
	closeOne := func(i int) {
		s := sockets[i]
		sockets[i] = nil // relinquish once, including uncertain close
		if s != nil && s.close() != nil {
			fail("socket_close")
		}
	}
	defer func() { // also release acquired descriptors on caller panic
		for i := range sockets {
			closeOne(i)
		}
	}()
	within := func() bool {
		now := clock()
		return ctx.Err() == nil && !now.IsZero() && !now.Before(o.last) && now.Sub(o.start) < pilotObservationMaxSpan
	}
	for i := range sockets {
		if indexes[i] == 0 {
			continue
		}
		if !within() {
			fail("window_deadline")
			break
		}
		s, e := open(pilotPath(i), tuple, indexes[i])
		sockets[i] = s
		if e != nil || s == nil {
			fail("socket_prepare")
			break
		}
	}
	if issue == "" {
		for i, s := range sockets {
			if s == nil {
				continue
			}
			if !within() {
				fail("window_deadline")
				break
			}
			if s.activate() != nil {
				fail("socket_activate")
				closeOne(i)
				break
			}
			active[i] = true
		}
	}
	if issue == "" {
		if !within() {
			fail("window_deadline")
		} else if experiment(ctx) != nil {
			fail("experiment_failed")
		}
	}
	// Quiesce even on cancellation or failed experiment. Failed activation
	// has no ownership proof; close rather than try another activation.
	for i, s := range sockets {
		if active[i] {
			if s.stop() != nil {
				fail("socket_stop")
				closeOne(i)
			} else {
				stopped[i] = true
			}
		}
	}
	// Only proven-stopped sockets may be drained. Preserve positive events on
	// those sockets even if the experiment or another socket failed. Bound
	// total reads by the observer cap plus one empty check per socket.
	for i, s := range sockets {
		if !stopped[i] {
			continue
		}
		for o.result.Issue == "" {
			if !within() {
				fail("window_deadline")
				break
			}
			meta, header, ok, e := s.receive()
			if e != nil {
				fail("socket_receive")
				break
			}
			if !ok {
				break
			}
			if !o.observe(pilotPath(i), meta, header[:], clock()) {
				break
			}
		}
		stats[i] = s.stats() // exactly once, after stopping; incomplete drain is not success
	}
	for i := range sockets {
		closeOne(i)
	}
	if ctx.Err() != nil {
		fail("window_deadline")
	}
	if issue != "" {
		o.fail(issue)
	}
	r := o.finish(clock(), stats)
	if !r.Complete {
		return r, errPilotWindow
	}
	return r, nil
}
