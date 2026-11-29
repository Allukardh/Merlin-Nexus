//go:build linux && (amd64 || arm64)

package measureproof

import (
	"errors"
	"math/bits"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const pilotReceiveBuffer = 64 << 10

type nativePilotWindowSocket struct {
	fd                                     int
	path                                   pilotPath
	index                                  int
	filter                                 []syscall.SockFilter
	protocol                               uint16
	attempted, stopped, drained, statsRead bool
}

func pilotPathName(p pilotPath) string {
	switch p {
	case pilotWAN:
		return "ppp0"
	case pilotTunnel:
		return "wgc1"
	}
	return ""
}
func (s *nativePilotWindowSocket) identity() bool {
	name := pilotPathName(s.path)
	if s.fd < 0 || name == "" || s.index <= 0 {
		return false
	}
	iface, e := net.InterfaceByName(name)
	return e == nil && iface.Index == s.index && iface.Flags&net.FlagUp != 0
}
func (s *nativePilotWindowSocket) bound(protocol uint16) bool {
	if !s.identity() || !pilotFilterLocked(s.fd) || !pilotFilterMatches(s.fd, s.filter) {
		return false
	}
	sa, e := syscall.Getsockname(s.fd)
	a, ok := sa.(*syscall.SockaddrLinklayer)
	if e != nil || !ok || a.Ifindex != s.index || bits.ReverseBytes16(a.Protocol) != protocol {
		return false
	}
	so, e := syscall.GetsockoptInt(s.fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
	return e == nil && so == 0
}

// Private, uncalled native adapter. No transmission API or promiscuous mode.
// Activation is separate and may only follow successful exact filter lock.
// Interface identity checks cannot exclude a delete/recreate ABA or transient
// firmware change. A later physical test must establish this ABI on Merlin.
func openNativePilotWindowSocket(path pilotPath, t pilotPacketTuple, index int) (pilotWindowSocket, error) {
	f := pilotNativeFilter(t, index)
	if pilotPathName(path) == "" || len(f) == 0 {
		return nil, errPilotWindow
	}
	if info, e := os.Stat("/proc/net/packet"); e != nil || !info.Mode().IsRegular() {
		return nil, errPilotWindow
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if e != nil {
		return nil, errors.Join(errPilotWindow, e)
	}
	s := &nativePilotWindowSocket{fd: fd, path: path, index: index, filter: f}
	fail := func() (pilotWindowSocket, error) { return nil, errors.Join(errPilotWindow, s.close()) }
	if !s.identity() || !dormantPacketSocket(fd) || syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, pilotReceiveBuffer) != nil {
		return fail()
	}
	size, e := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	if e != nil || size <= 0 || size > 2*pilotReceiveBuffer || lockExactPilotFilter(fd, f) != nil || !dormantPilotStatsZero(fd) || !s.identity() {
		return fail()
	}
	return s, nil
}
func (s *nativePilotWindowSocket) activate() error {
	if s.attempted || !s.identity() || !dormantPacketSocket(s.fd) || !pilotFilterLocked(s.fd) || !pilotFilterMatches(s.fd, s.filter) {
		return errPilotWindow
	}
	s.attempted = true
	if syscall.Bind(s.fd, &syscall.SockaddrLinklayer{Protocol: bits.ReverseBytes16(syscall.ETH_P_ALL), Ifindex: s.index}) != nil || !s.bound(syscall.ETH_P_ALL) {
		return errPilotWindow
	}
	s.protocol = syscall.ETH_P_ALL
	return nil
}
func (s *nativePilotWindowSocket) stop() error {
	if s.protocol != syscall.ETH_P_ALL || s.stopped || !s.bound(syscall.ETH_P_ALL) {
		return errPilotWindow
	}
	// 4.19 upstream rehook synchronizes old packet taps. IPv4-specific
	// subscription plus the immutable IPv6-only filter rejects new delivery.
	// Not proof of exact vendor implementation or network packet quiescence.
	if syscall.Bind(s.fd, &syscall.SockaddrLinklayer{Protocol: bits.ReverseBytes16(syscall.ETH_P_IP), Ifindex: s.index}) != nil || !s.bound(syscall.ETH_P_IP) {
		return errPilotWindow
	}
	s.protocol = syscall.ETH_P_IP
	s.stopped = true
	return nil
}
func (s *nativePilotWindowSocket) receive() (pilotPacketMeta, [pilotHeaderBytes]byte, bool, error) {
	var b [pilotHeaderBytes]byte
	if !s.stopped || s.drained || s.statsRead || s.fd < 0 {
		return pilotPacketMeta{}, b, false, errPilotWindow
	}
	n, oob, flags, from, e := syscall.Recvmsg(s.fd, b[:], nil, syscall.MSG_DONTWAIT)
	if errors.Is(e, syscall.EAGAIN) {
		s.drained = true
		return pilotPacketMeta{}, b, false, nil
	}
	a, ok := from.(*syscall.SockaddrLinklayer)
	if e != nil || n != len(b) || oob != 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 || !ok {
		return pilotPacketMeta{}, [pilotHeaderBytes]byte{}, false, errPilotWindow
	}
	return pilotPacketMeta{a.Ifindex, bits.ReverseBytes16(a.Protocol), a.Pkttype}, b, true, nil
}
func (s *nativePilotWindowSocket) stats() pilotFinalStats {
	if !s.stopped || s.statsRead || s.fd < 0 {
		return pilotFinalStats{}
	}
	s.statsRead = true
	if !s.bound(syscall.ETH_P_IP) {
		return pilotFinalStats{}
	}
	version, e := syscall.GetsockoptInt(s.fd, syscall.SOL_PACKET, pilotPacketVersion)
	if e != nil || version != 0 {
		return pilotFinalStats{}
	}
	var v [2]uint32
	n := uint32(unsafe.Sizeof(v))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(s.fd), syscall.SOL_PACKET, syscall.PACKET_STATISTICS, uintptr(unsafe.Pointer(&v[0])), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 || n != uint32(unsafe.Sizeof(v)) || !s.bound(syscall.ETH_P_IP) {
		return pilotFinalStats{}
	}
	// Retain valid counters even for an incomplete drain; the controller
	// separately marks the observation incomplete on timeout/cap/read error.
	return pilotFinalStats{s.index, v[0], v[1], true}
}
func (s *nativePilotWindowSocket) close() error {
	if s.fd < 0 {
		return errPilotWindow
	}
	fd := s.fd
	s.fd = -1
	return syscall.Close(fd)
}
