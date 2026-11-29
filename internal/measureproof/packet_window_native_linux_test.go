//go:build linux && (amd64 || arm64)

package measureproof

import (
	"errors"
	"syscall"
	"testing"
)

func TestNativePilotWindowRejectsUnprepared(t *testing.T) {
	o, _, _, _ := observerFixture(t)
	for _, p := range []pilotPath{2, 255} {
		if s, e := openNativePilotWindowSocket(p, o.tuple, 4); s != nil || !errors.Is(e, errPilotWindow) {
			t.Fatal(s, e)
		}
	}
	for _, idx := range []int{0, -1} {
		if s, e := openNativePilotWindowSocket(pilotWAN, o.tuple, idx); s != nil || !errors.Is(e, errPilotWindow) {
			t.Fatal(s, e)
		}
	}
	fd, e := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		t.Fatal(e)
	}
	s := &nativePilotWindowSocket{fd: fd, path: pilotWAN, index: 0}
	if s.activate() == nil || s.stop() == nil || s.stats().valid {
		t.Fatal("unprepared admitted")
	}
	if _, _, ok, e := s.receive(); ok || e == nil {
		t.Fatal("unprepared receive")
	}
	if e = s.close(); e != nil || s.fd != -1 || s.close() == nil {
		t.Fatal(e, s.fd)
	}
}
