//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"syscall"
	"testing"
)

func TestLinuxSocketLocalFD(t *testing.T) {
	raw, e := openLinuxCellSocket()
	if e != nil {
		t.Fatal(e)
	}
	s := raw.(*linuxCellSocket)
	fd := s.fd
	// Local descriptor only: no connect, no public source, no policy changes.
	if e := syscall.SetsockoptInt(fd, syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY, 1); e != nil {
		_ = s.close()
		t.Fatal(e)
	}
	if e := syscall.Bind(fd, &syscall.SockaddrInet6{Addr: netip.IPv6Loopback().As16()}); e != nil {
		_ = s.close()
		t.Fatal(e)
	}
	sa, e := syscall.Getsockname(fd)
	if e != nil {
		_ = s.close()
		t.Fatal(e)
	}
	addr, e := socketAddr6(sa)
	if e != nil || addr.Addr() != netip.IPv6Loopback() || addr.Port() == 0 {
		_ = s.close()
		t.Fatal(addr, e)
	}
	c, _ := makeCycleCell("wgc1", "google")
	if _, e := s.connect(context.Background(), c.target, socketBudget); e == nil {
		_ = s.close()
		t.Fatal("unprepared connect accepted")
	}
	if e := s.close(); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(s.close(), errSocketUncertain) {
		t.Fatal("double close accepted")
	}
}
func TestConnectStatus(t *testing.T) {
	for _, v := range []struct {
		err    error
		status TCPStatus
	}{{nil, TCPConnected}, {syscall.ECONNREFUSED, TCPRefused}, {syscall.ETIMEDOUT, TCPTimeout}, {syscall.ENETUNREACH, TCPUnknown}, {syscall.EACCES, TCPUnknown}, {syscall.EINTR, TCPUnknown}} {
		got, e := connectStatus(v.err)
		if got != v.status || (got == TCPUnknown) != (e != nil) {
			t.Fatal(v, got, e)
		}
	}
}
