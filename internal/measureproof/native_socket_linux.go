//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

var errNativeResidualGate = errors.New("marked native cycle withheld; residual TCP containment not established")

// No native marked attempt until a separately validated containment design
// exists. SO_LINGER reduces residual TCP state, not proof of packet drain.
func nativeCellAdmitted(c cycleCell) bool {
	return validSocketCell(c) && c.mark == 0
}

func abortiveCloseVerified(fd int) bool {
	var v syscall.Linger
	n := uint32(unsafe.Sizeof(v))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_LINGER, uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&n)), 0)
	return errno == 0 && n == uint32(unsafe.Sizeof(v)) && v.Onoff == 1 && v.Linger == 0
}
func setAbortiveClose(fd int) error {
	if e := syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 0}); e != nil {
		return e
	}
	if !abortiveCloseVerified(fd) {
		return errSocketProof
	}
	return nil
}

// An unexported, single-owner FD. No CLI or worker entry calls this adapter.
type linuxCellSocket struct {
	fd                  int
	cell                cycleCell
	prepared, attempted bool
	calibration         bool
}

func openLinuxCellSocket() (cellSocket, error) {
	return openLinuxTCP(false)
}

func openCalibrationTCP() (cellSocket, error) {
	return openLinuxTCP(true)
}

func openLinuxTCP(calibration bool) (cellSocket, error) {
	fd, e := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, syscall.IPPROTO_TCP)
	if e != nil {
		return nil, e
	}
	return &linuxCellSocket{fd: fd, calibration: calibration}, nil
}
func (s *linuxCellSocket) admits(c cycleCell) bool {
	if s.calibration {
		return c == calibrationCell()
	}
	return nativeCellAdmitted(c)
}

func (s *linuxCellSocket) prepare(c cycleCell, source netip.Addr) error {
	if s.fd < 0 || s.prepared || (!s.calibration && !validSocketCell(c)) || !publicTarget(source) {
		return errSocketProof
	}
	if !s.admits(c) {
		return errNativeResidualGate
	}
	if e := setAbortiveClose(s.fd); e != nil {
		return e
	}
	s.prepared = true
	s.cell = c
	if e := syscall.SetsockoptInt(s.fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); e != nil {
		return e
	}
	if e := syscall.SetsockoptString(s.fd, syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, c.iface); e != nil {
		return e
	}
	if !s.calibration {
		if e := syscall.SetsockoptInt(s.fd, syscall.SOL_SOCKET, syscall.SO_MARK, int(c.mark)); e != nil {
			return e
		}
	}
	return syscall.Bind(s.fd, &syscall.SockaddrInet6{Addr: source.As16()})
}
func readBoundDevice(fd int) (string, error) {
	var b [16]byte
	n := uint32(len(b))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&n)), 0)
	if errno != 0 {
		return "", errno
	}
	if n < 2 || n > uint32(len(b)) || b[n-1] != 0 {
		return "", errSocketProof
	}
	for _, v := range b[:n-1] {
		if v == 0 {
			return "", errSocketProof
		}
	}
	return string(b[:n-1]), nil
}
func socketAddr6(sa syscall.Sockaddr) (netip.AddrPort, error) {
	v, ok := sa.(*syscall.SockaddrInet6)
	if !ok || v.ZoneId != 0 || v.Port < 1 || v.Port > 65535 {
		return netip.AddrPort{}, errSocketProof
	}
	a := netip.AddrFrom16(v.Addr)
	if a.Is4In6() || !a.Is6() {
		return netip.AddrPort{}, errSocketProof
	}
	return netip.AddrPortFrom(a, uint16(v.Port)), nil
}
func (s *linuxCellSocket) identity() (v socketIdentity, e error) {
	if s.fd < 0 || !s.prepared {
		return v, errSocketProof
	}
	v.device, e = readBoundDevice(s.fd)
	if e != nil {
		return v, e
	}
	// Observe the current kernel index for the read-back bound name. This is
	// not an atomic proof of the socket's numeric bind index across a rebuild.
	link, e := net.InterfaceByName(v.device)
	if e != nil || link.Index <= 0 || uint64(link.Index) > uint64(^uint32(0)) {
		return v, errSocketProof
	}
	v.index = uint32(link.Index)
	mark, e := syscall.GetsockoptInt(s.fd, syscall.SOL_SOCKET, syscall.SO_MARK)
	if e != nil {
		return v, e
	}
	v.mark = uint32(mark)
	only, e := syscall.GetsockoptInt(s.fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
	if e != nil {
		return v, e
	}
	v.ipv6Only = only == 1
	sa, e := syscall.Getsockname(s.fd)
	if e != nil {
		return v, e
	}
	v.source, e = socketAddr6(sa)
	if e != nil {
		return v, e
	}
	peer, e := syscall.Getpeername(s.fd)
	if errors.Is(e, syscall.ENOTCONN) {
		return v, nil
	}
	if e != nil {
		return v, e
	}
	v.peer, e = socketAddr6(peer)
	return v, e
}
func connectStatus(e error) (TCPStatus, error) {
	switch {
	case e == nil:
		return TCPConnected, nil
	case errors.Is(e, syscall.ECONNREFUSED):
		return TCPRefused, nil
	case errors.Is(e, syscall.ETIMEDOUT):
		return TCPTimeout, nil
	default:
		return TCPUnknown, e
	}
}
func (s *linuxCellSocket) connect(ctx context.Context, target netip.AddrPort, budget time.Duration) (TCPStatus, error) {
	if s.fd < 0 || !s.prepared || s.attempted || !s.admits(s.cell) || !abortiveCloseVerified(s.fd) || target != s.cell.target || budget <= 0 || budget > socketBudget || ctx.Err() != nil {
		return TCPUnknown, errSocketProof
	}
	s.attempted = true
	end := time.Now().Add(budget)
	ep, e := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if e != nil {
		return TCPUnknown, e
	}
	defer syscall.Close(ep)
	event := syscall.EpollEvent{Events: syscall.EPOLLOUT | syscall.EPOLLERR | syscall.EPOLLHUP, Fd: int32(s.fd)}
	if e = syscall.EpollCtl(ep, syscall.EPOLL_CTL_ADD, s.fd, &event); e != nil {
		return TCPUnknown, e
	}
	if ctx.Err() != nil {
		return TCPUnknown, ctx.Err()
	}
	e = syscall.Connect(s.fd, &syscall.SockaddrInet6{Addr: target.Addr().As16(), Port: int(target.Port())})
	if !errors.Is(e, syscall.EINPROGRESS) {
		return connectStatus(e)
	}
	var events [1]syscall.EpollEvent
	for {
		if e = ctx.Err(); e != nil {
			return TCPUnknown, e
		}
		left := time.Until(end)
		if left <= 0 {
			return TCPTimeout, nil
		}
		if left > 50*time.Millisecond {
			left = 50 * time.Millisecond
		}
		n, e := syscall.EpollWait(ep, events[:], int((left+time.Millisecond-1)/time.Millisecond))
		if errors.Is(e, syscall.EINTR) {
			continue
		}
		if e != nil {
			return TCPUnknown, e
		}
		if n == 0 {
			continue
		}
		if n != 1 || events[0].Fd != int32(s.fd) {
			return TCPUnknown, errSocketProof
		}
		if e = ctx.Err(); e != nil {
			return TCPUnknown, e
		}
		v, e := syscall.GetsockoptInt(s.fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
		if e != nil {
			return TCPUnknown, e
		}
		if v == 0 {
			return TCPConnected, nil
		}
		return connectStatus(syscall.Errno(v))
	}
}
func (s *linuxCellSocket) close() error {
	if s.fd < 0 {
		return errSocketUncertain
	}
	fd := s.fd
	s.fd = -1
	// Never retry close: Linux can release the descriptor even when close
	// reports an error. The caller must retain protection on uncertainty.
	verified := !s.attempted || abortiveCloseVerified(fd)
	e := syscall.Close(fd)
	if !verified {
		return errors.Join(errSocketUncertain, e)
	}
	return e
}
