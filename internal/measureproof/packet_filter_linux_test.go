//go:build linux && (amd64 || arm64)

package measureproof

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"syscall"
	"testing"
)

func syntheticPilotPacket(src, dst netip.AddrPort) []byte {
	b := make([]byte, 100)
	b[0] = 0x60
	b[6] = 6
	binary.BigEndian.PutUint16(b[4:], 60)
	s, d := src.Addr().As16(), dst.Addr().As16()
	copy(b[8:24], s[:])
	copy(b[24:40], d[:])
	binary.BigEndian.PutUint16(b[40:], src.Port())
	binary.BigEndian.PutUint16(b[42:], dst.Port())
	b[52] = 0x50
	b[53] = 2
	for i := 60; i < len(b); i++ {
		b[i] = 0xa5
	}
	return b
}

func TestPilotPacketFilterKernelSynthetic(t *testing.T) {
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	f := pilotPacketFilter(tuple)
	if len(f) == 0 {
		t.Fatal("missing filter")
	}
	// Real Linux classic BPF on a private AF_UNIX datagram pair. No IP
	// networking, packet capture, privileged capability or public endpoint.
	pair, e := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer syscall.Close(pair[0])
	defer syscall.Close(pair[1])
	if e = syscall.AttachLsf(pair[1], f); e != nil {
		t.Fatal(e)
	}
	check := func(name string, b []byte, accept bool) {
		t.Helper()
		if e := syscall.Sendto(pair[0], b, 0, nil); e != nil {
			t.Fatal(name, e)
		}
		var buf [256]byte
		n, _, e := syscall.Recvfrom(pair[1], buf[:], 0)
		if accept {
			if e != nil || n != pilotHeaderBytes || string(buf[:n]) != string(b[:pilotHeaderBytes]) {
				t.Fatal(name, n, e)
			}
		} else if !errors.Is(e, syscall.EAGAIN) {
			t.Fatal(name, "unexpected delivery", n, e)
		}
	}
	for _, reverse := range []bool{false, true} {
		src, dst := tuple.local, pilotPacketTarget
		if reverse {
			src, dst = dst, src
		}
		b := syntheticPilotPacket(src, dst)
		check("valid", b, true)
		options := append([]byte(nil), b...)
		options[52] = 0xf0
		check("TCP options", options, true)
		minimum := append([]byte(nil), b[:60]...)
		binary.BigEndian.PutUint16(minimum[4:], 20)
		check("minimum TCP", minimum, true)
		for _, flags := range []byte{0x12, 0x04, 0x10, 0x01} {
			b[53] = flags
			check("flags", b, true)
		}
		// Exact addresses and both ports; each changed byte must be rejected.
		for i := 8; i < 44; i++ {
			bad := append([]byte(nil), b...)
			bad[i] ^= 1
			check("tuple mismatch", bad, false)
		}
		for _, v := range []struct {
			off   int
			value byte
		}{{0, 0x40}, {6, 17}, {6, 44}, {6, 0}, {6, 43}, {6, 60}, {52, 0x40}} {
			bad := append([]byte(nil), b...)
			bad[v.off] = v.value
			check("header", bad, false)
		}
		for _, n := range []int{0, 1, 39, 40, 53, 54, 59, 60, 99} {
			check("short", b[:n], false)
		}
		for _, n := range []uint16{0, 19, 20} {
			bad := append([]byte(nil), b...)
			binary.BigEndian.PutUint16(bad[4:], n)
			bad[52] = 0x60
			check("declared header length", bad, false)
		}
	}
}
func TestPilotPacketFilterInvalidTuple(t *testing.T) {
	for _, a := range []netip.AddrPort{{}, netip.MustParseAddrPort("127.0.0.1:52345"), netip.MustParseAddrPort("[::1]:52345"), netip.MustParseAddrPort("[fe80::1%wgc1]:52345"), netip.MustParseAddrPort("[2001:db8::1]:0"), pilotPacketTarget} {
		if pilotPacketFilter(pilotPacketTuple{a}) != nil {
			t.Fatal("invalid tuple", a)
		}
	}
}
