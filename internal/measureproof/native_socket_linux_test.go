//go:build linux && (amd64 || arm64)

package measureproof

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"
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

func TestNativeResidualGate(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for _, endpoint := range []string{"cloudflare", "google"} {
			c, _ := makeCycleCell(iface, endpoint)
			if nativeCellAdmitted(c) != (iface == "ppp0") {
				t.Fatal(c)
			}
			if iface != "ppp0" {
				b, e := runNativeCycle(context.Background(), iface, endpoint)
				if b.valid || !errors.Is(e, errNativeResidualGate) {
					t.Fatal(b, e)
				}
			}
		}
	}
}

func TestLinuxAbortiveCloseOption(t *testing.T) {
	raw, e := openLinuxCellSocket()
	if e != nil {
		t.Fatal(e)
	}
	s := raw.(*linuxCellSocket)
	defer s.close()
	if abortiveCloseVerified(s.fd) {
		t.Fatal("unexpected default linger")
	}
	if e = setAbortiveClose(s.fd); e != nil || !abortiveCloseVerified(s.fd) {
		t.Fatal(e)
	}
	if e = syscall.SetsockoptLinger(s.fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1, Linger: 1}); e != nil {
		t.Fatal(e)
	}
	if abortiveCloseVerified(s.fd) {
		t.Fatal("nonzero linger accepted")
	}
	// Model a changed option after a connect attempt, without sending traffic.
	s.attempted = true
	if e = s.close(); !errors.Is(e, errSocketUncertain) || s.fd != -1 {
		t.Fatal(e, s.fd)
	}
}

func TestLinuxAbortiveCloseLoopback(t *testing.T) {
	// Actual local IPv6 TCP only. No public target, native rule, mark or payload.
	ln, e := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback})
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	if e = ln.SetDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	client, e := net.DialTimeout("tcp6", ln.Addr().String(), 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer client.Close()
	peer, e := ln.AcceptTCP()
	if e != nil {
		t.Fatal(e)
	}
	defer peer.Close()
	conn, e := client.(*net.TCPConn).SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var optionErr error
	if e = conn.Control(func(fd uintptr) { optionErr = setAbortiveClose(int(fd)) }); e != nil || optionErr != nil {
		t.Fatal(e, optionErr)
	}
	if e = client.Close(); e != nil {
		t.Fatal(e)
	}
	if e = peer.SetReadDeadline(time.Now().Add(2 * time.Second)); e != nil {
		t.Fatal(e)
	}
	var b [1]byte
	if n, e := peer.Read(b[:]); n != 0 || !errors.Is(e, syscall.ECONNRESET) {
		t.Fatal(n, e)
	}
}
