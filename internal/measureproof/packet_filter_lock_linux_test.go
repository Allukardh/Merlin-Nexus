//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"
)

func TestPilotFilterLockKernel(t *testing.T) {
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(pair[0])
	defer syscall.Close(pair[1])
	fd := pair[1]
	f := pilotPacketFilter(tuple)
	if pilotFilterMatches(fd, f) || pilotFilterLocked(fd) {
		t.Fatal("initial filter present")
	}
	if e = lockExactPilotFilter(fd, f); e != nil {
		t.Fatal(e)
	}
	if !pilotFilterLocked(fd) || !pilotFilterMatches(fd, f) {
		t.Fatal("lock missing")
	}
	altered := append([]syscall.SockFilter(nil), f...)
	altered[0].K++
	for _, wrong := range [][]syscall.SockFilter{altered, f[:len(f)-1], append(append([]syscall.SockFilter(nil), f...), syscall.SockFilter{}), nil} {
		if pilotFilterMatches(fd, wrong) {
			t.Fatal("different filter accepted")
		}
	}
	if e = syscall.AttachLsf(fd, []syscall.SockFilter{{Code: syscall.BPF_RET | syscall.BPF_K, K: 0xffffffff}}); !errors.Is(e, syscall.EPERM) {
		t.Fatal("replace", e)
	}
	if e = syscall.DetachLsf(fd); !errors.Is(e, syscall.EPERM) {
		t.Fatal("detach", e)
	}
	if e = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, pilotSOLockFilter, 0); !errors.Is(e, syscall.EPERM) {
		t.Fatal("unlock", e)
	}
	if !pilotFilterLocked(fd) || !pilotFilterMatches(fd, f) {
		t.Fatal("filter changed")
	}
	b := syntheticPilotPacket(tuple.local, pilotPacketTarget)
	if e = syscall.Sendto(pair[0], b, 0, nil); e != nil {
		t.Fatal(e)
	}
	var buf [100]byte
	n, _, e := syscall.Recvfrom(fd, buf[:], 0)
	if e != nil || n != pilotHeaderBytes {
		t.Fatal(n, e)
	}
	if dormantPilotStatsZero(fd) || pilotFilterMatches(-1, f) || pilotFilterLocked(-1) {
		t.Fatal("wrong descriptor accepted")
	}
}
func TestDormantPilotFilterCapability(t *testing.T) {
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	if e := probeDormantPilotFilter(context.Background(), pilotPacketTuple{}, 1); !errors.Is(e, errPilotFilterLock) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := probeDormantPilotFilter(ctx, tuple, 1); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	e := probeDormantPilotFilter(context.Background(), tuple, 1)
	if errors.Is(e, syscall.EPERM) || errors.Is(e, syscall.EACCES) || errors.Is(e, syscall.EAFNOSUPPORT) || errors.Is(e, syscall.EPROTONOSUPPORT) {
		t.Skip("packet socket capability unavailable")
	}
	if e != nil {
		t.Fatal(e)
	}
}

func TestPilotNativeFilterRejectsAbsentMetadata(t *testing.T) {
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	for _, index := range []int{0, -1, 1 << 31} {
		if pilotNativeFilter(tuple, index) != nil {
			t.Fatal(index)
		}
	}
	f := pilotNativeFilter(tuple, 9)
	base := pilotPacketFilter(tuple)
	if len(f) != len(base)+4 || int(f[1].Jf)+2 != len(f)-1 || int(f[3].Jf)+4 != len(f)-1 {
		t.Fatal("reject jump")
	}
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(pair[0])
	defer syscall.Close(pair[1])
	if e = lockExactPilotFilter(pair[1], f); e != nil {
		t.Fatal(e)
	}
	if e = syscall.Sendto(pair[0], syntheticPilotPacket(tuple.local, pilotPacketTarget), 0, nil); e != nil {
		t.Fatal(e)
	}
	var buf [100]byte
	if _, _, e = syscall.Recvfrom(pair[1], buf[:], 0); !errors.Is(e, syscall.EAGAIN) {
		t.Fatal("missing protocol/index accepted", e)
	}
}
