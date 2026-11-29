//go:build linux && (amd64 || arm64)

package measureproof

import (
	"encoding/binary"
	"net/netip"
	"syscall"
)

// Offline filter construction only. No AF_PACKET binding or receiving path.
// SOCK_DGRAM is expected to expose the IPv6 header at offset zero; this
// must be established on each actual interface before interpreting evidence.
const pilotHeaderBytes = 54 // IPv6 header + TCP through flags; no payload/options.

var pilotPacketTarget = netip.MustParseAddrPort("[2606:4700:4700::1111]:443")

type pilotPacketTuple struct{ local netip.AddrPort }

func (t pilotPacketTuple) valid() bool {
	a := t.local.Addr()
	return a.Is6() && a.Zone() == "" && netip.MustParsePrefix("2000::/3").Contains(a) && a != pilotPacketTarget.Addr() && t.local.Port() != 0
}

// Both directions of one exact TCP tuple. Reject extension headers, fragments,
// jumbograms and short/invalid fixed headers. Rejection is not evidence of
// no traffic: rewritten tuples and unobserved packet forms remain blind spots.
func pilotPacketFilter(t pilotPacketTuple) []syscall.SockFilter {
	if !t.valid() {
		return nil
	}
	var p []syscall.SockFilter
	var common []int
	add := func(code uint16, k uint32) { p = append(p, syscall.SockFilter{Code: code, K: k}) }
	test := func(code uint16, k uint32) int { add(code, k); return len(p) - 1 }
	eq := func(size uint16, off, val uint32) int {
		add(syscall.BPF_LD|size|syscall.BPF_ABS, off)
		return test(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, val)
	}
	add(syscall.BPF_LD|syscall.BPF_W|syscall.BPF_LEN, 0)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JGE|syscall.BPF_K, 60))
	add(syscall.BPF_LD|syscall.BPF_B|syscall.BPF_ABS, 0)
	add(syscall.BPF_ALU|syscall.BPF_AND|syscall.BPF_K, 0xf0)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x60))
	common = append(common, eq(syscall.BPF_B, 6, 6))
	add(syscall.BPF_LD|syscall.BPF_H|syscall.BPF_ABS, 4)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JGE|syscall.BPF_K, 20))
	// Require the declared IPv6 packet to fit the observed buffer.
	add(syscall.BPF_ALU|syscall.BPF_ADD|syscall.BPF_K, 40)
	add(syscall.BPF_MISC|syscall.BPF_TAX, 0)
	add(syscall.BPF_LD|syscall.BPF_W|syscall.BPF_LEN, 0)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JGE|syscall.BPF_X, 0))
	// TCP data offset in bytes must be >=20 and <= declared IPv6 payload.
	add(syscall.BPF_LD|syscall.BPF_B|syscall.BPF_ABS, 52)
	add(syscall.BPF_ALU|syscall.BPF_AND|syscall.BPF_K, 0xf0)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JGE|syscall.BPF_K, 0x50))
	add(syscall.BPF_ALU|syscall.BPF_RSH|syscall.BPF_K, 2)
	add(syscall.BPF_MISC|syscall.BPF_TAX, 0)
	add(syscall.BPF_LD|syscall.BPF_H|syscall.BPF_ABS, 4)
	common = append(common, test(syscall.BPF_JMP|syscall.BPF_JGE|syscall.BPF_X, 0))
	branch := func(src, dst netip.AddrPort) []int {
		var checks []int
		for i, a := range []netip.Addr{src.Addr(), dst.Addr()} {
			b := a.As16()
			for j := 0; j < 16; j += 4 {
				checks = append(checks, eq(syscall.BPF_W, uint32(8+16*i+j), binary.BigEndian.Uint32(b[j:j+4])))
			}
		}
		checks = append(checks, eq(syscall.BPF_H, 40, uint32(src.Port())), eq(syscall.BPF_H, 42, uint32(dst.Port())))
		add(syscall.BPF_RET|syscall.BPF_K, pilotHeaderBytes)
		return checks
	}
	jumpFalse := func(checks []int, dest int) {
		for _, i := range checks {
			p[i].Jf = uint8(dest - i - 1)
		}
	}
	forward := branch(t.local, pilotPacketTarget)
	jumpFalse(forward, len(p))
	reverse := branch(pilotPacketTarget, t.local)
	jumpFalse(reverse, len(p))
	jumpFalse(common, len(p))
	add(syscall.BPF_RET|syscall.BPF_K, 0)
	return p
}
