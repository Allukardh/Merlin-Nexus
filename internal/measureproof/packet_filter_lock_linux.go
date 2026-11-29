//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"math"
	"runtime"
	"slices"
	"syscall"
	"unsafe"
)

const (
	pilotSOGetFilter   = syscall.SO_ATTACH_FILTER // Linux SO_GET_FILTER alias
	pilotSOLockFilter  = 44                       // asm-generic/socket.h, amd64 and arm64
	pilotPacketVersion = 10                       // PACKET_VERSION, uapi/linux/if_packet.h
	pilotSKFProtocol   = 0xfffff000               // SKF_AD_OFF + SKF_AD_PROTOCOL
	pilotSKFIfindex    = 0xfffff008               // SKF_AD_OFF + SKF_AD_IFINDEX
)

var errPilotFilterLock = errors.New("pilot filter identity or lock unverified")

// SO_GET_FILTER uses an instruction count, not a byte length. This is a
// Linux-specific ABI. Read one extra slot so a longer filter cannot compare
// equal to a prefix. Only a private, inactive socket may be prepared.
func pilotFilterMatches(fd int, want []syscall.SockFilter) bool {
	if len(want) == 0 || len(want) > 256 {
		return false
	}
	buf := make([]syscall.SockFilter, len(want)+1)
	n := uint32(len(buf))
	_, _, e := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, pilotSOGetFilter, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0)
	runtime.KeepAlive(buf)
	if e != 0 || n != uint32(len(want)) {
		return false
	}
	return slices.Equal(buf[:len(want)], want)
}
func pilotFilterLocked(fd int) bool {
	n, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, pilotSOLockFilter)
	return e == nil && n == 1
}

// Caller owns the descriptor and closes it on any error. No receive, bind,
// send, filter replacement after locking, or general filter API is exposed.
func lockExactPilotFilter(fd int, want []syscall.SockFilter) error {
	if len(want) == 0 || len(want) > 256 || syscall.AttachLsf(fd, want) != nil || !pilotFilterMatches(fd, want) {
		return errPilotFilterLock
	}
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, pilotSOLockFilter, 1) != nil || !pilotFilterLocked(fd) || !pilotFilterMatches(fd, want) {
		return errPilotFilterLock
	}
	return nil
}

// Upstream 4.19 transmit taps use ptype_all, not the IPv6-specific list.
// A future active socket therefore needs an ETH_P_ALL subscription scoped to
// one device, but ONLY after the protocol and index guarded filter is locked.
// The original G5G header program remains a synthetic-testable component.
func pilotNativeFilter(t pilotPacketTuple, index int) []syscall.SockFilter {
	base := pilotPacketFilter(t)
	if len(base) == 0 || len(base) > 253 || index <= 0 || uint64(index) > math.MaxInt32 {
		return nil
	}
	return append([]syscall.SockFilter{
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: pilotSKFProtocol},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: pilotEtherIPv6, Jf: uint8(len(base) + 1)},
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: pilotSKFIfindex},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: uint32(index), Jf: uint8(len(base) - 1)},
	}, base...)
}

// Only on an inactive fresh protocol-zero socket. PACKET_STATISTICS reads
// reset the counters; never call this on an active observer's stats epoch.
func dormantPilotStatsZero(fd int) bool {
	if !dormantPacketSocket(fd) {
		return false
	}
	version, e := syscall.GetsockoptInt(fd, syscall.SOL_PACKET, pilotPacketVersion)
	if e != nil || version != 0 {
		return false
	} // TPACKET_V1
	var stats [2]uint32
	n := uint32(unsafe.Sizeof(stats))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_PACKET, syscall.PACKET_STATISTICS, uintptr(unsafe.Pointer(&stats[0])), uintptr(unsafe.Pointer(&n)), 0)
	return errno == 0 && n == uint32(unsafe.Sizeof(stats)) && stats == ([2]uint32{})
}

// G5I capability only. No activated observer is returned, and no actual
// packet is delivered. A later authorized diagnostic must choose the tuple.
func probeDormantPilotFilter(ctx context.Context, t pilotPacketTuple, index int) error {
	want := pilotNativeFilter(t, index)
	if len(want) == 0 {
		return errPilotFilterLock
	}
	return withDormantPacketSocket(ctx, func(fd int) error {
		if e := lockExactPilotFilter(fd, want); e != nil {
			return e
		}
		if !dormantPilotStatsZero(fd) {
			return errPilotFilterLock
		}
		return nil
	})
}
