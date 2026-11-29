//go:build linux && (amd64 || arm64)

package measureproof

import (
	"encoding/binary"
	"net/netip"
	"time"
)

// G5H is an offline accounting contract, not an AF_PACKET receiver. It
// accepts only G5G's clipped header and kernel-origin metadata supplied by a
// future trusted adapter. No raw header, address or port is in the report.
const (
	pilotObservationMaxSpan = 10 * time.Second
	pilotObservationMax     = 256
	pilotEtherIPv6          = 0x86dd // host byte order, converted by adapter
	pilotPacketHost         = 0
	pilotPacketOutgoing     = 4
)

type pilotPath uint8

const (
	pilotWAN pilotPath = iota
	pilotTunnel
)

type pilotPacketMeta struct {
	index    int
	protocol uint16
	kind     uint8
}

type pilotFlagCounts struct {
	Packets, SYN, SYNACK, RST, FIN, Other uint32
}

type pilotPathCounts struct {
	In, Out                    pilotFlagCounts
	KernelPackets, KernelDrops uint32
	StatsVerified              bool
}

type pilotObservation struct {
	WAN, Tunnel pilotPathCounts
	Complete    bool // bounded accounting only, never a no-leak verdict
	Issue       string
}

// These counters must describe the same fresh socket and interval, not a
// reused or reset statistics epoch. Actual Linux PACKET_STATISTICS semantics
// and the adapter's readback/stop sequence must be verified separately.
type pilotFinalStats struct {
	index          int
	packets, drops uint32
	valid          bool
}

type pilotObserver struct {
	tuple       pilotPacketTuple
	indexes     [2]int // ppp0, wgc1; mapped by trusted adapter before collection
	start, last time.Time
	received    [2]uint32
	result      pilotObservation
	finished    bool
}

func newPilotObserver(t pilotPacketTuple, wanIndex, tunnelIndex int, start time.Time) *pilotObserver {
	if wanIndex <= 0 {
		return nil
	}
	return newScopedPilotObserver(t, [2]int{wanIndex, tunnelIndex}, start)
}

// A zero WAN index denotes the calibration's deliberately unobserved path.
func newScopedPilotObserver(t pilotPacketTuple, indexes [2]int, start time.Time) *pilotObserver {
	if !t.valid() || indexes[0] < 0 || indexes[1] <= 0 || indexes[0] == indexes[1] || start.IsZero() {
		return nil
	}
	return &pilotObserver{tuple: t, indexes: indexes, start: start, last: start}
}

func (o *pilotObserver) fail(issue string) {
	if o.result.Issue == "" {
		o.result.Issue = issue
	}
}

// Recheck tuple and basic header grammar even after the kernel filter. The
// original packet length is not available in the clipped header; G5G and the
// future adapter must establish that separately. Do not parse extension chains.
func pilotHeaderDirection(t pilotPacketTuple, b []byte) (out bool, ok bool) {
	if len(b) != pilotHeaderBytes || b[0]>>4 != 6 || b[6] != 6 {
		return false, false
	}
	payload := int(binary.BigEndian.Uint16(b[4:6]))
	tcp := int(b[52]>>4) * 4
	if tcp < 20 || tcp > payload {
		return false, false
	}
	var src, dst [16]byte
	copy(src[:], b[8:24])
	copy(dst[:], b[24:40])
	s := netip.AddrPortFrom(netip.AddrFrom16(src), binary.BigEndian.Uint16(b[40:42]))
	d := netip.AddrPortFrom(netip.AddrFrom16(dst), binary.BigEndian.Uint16(b[42:44]))
	switch {
	case s == t.local && d == pilotPacketTarget:
		return true, true
	case s == pilotPacketTarget && d == t.local:
		return false, true
	default:
		return false, false
	}
}

func (c *pilotFlagCounts) add(flags byte) {
	c.Packets++
	// RST and FIN take precedence. Classify rather than assert a valid TCP
	// state transition; duplicates/retransmits are not deduplicated.
	switch {
	case flags&0x04 != 0:
		c.RST++
	case flags&0x01 != 0:
		c.FIN++
	case flags&0x12 == 0x12:
		c.SYNACK++
	case flags&0x02 != 0:
		c.SYN++
	default:
		c.Other++
	}
}

func (o *pilotObserver) observe(path pilotPath, meta pilotPacketMeta, header []byte, at time.Time) bool {
	if o.finished || o.result.Issue != "" {
		return false
	}
	if path > pilotTunnel || o.indexes[path] == 0 || meta.index != o.indexes[path] || meta.protocol != pilotEtherIPv6 {
		o.fail("interface_or_protocol")
		return false
	}
	if at.IsZero() || at.Before(o.last) || at.Sub(o.start) > pilotObservationMaxSpan {
		o.fail("observation_time")
		return false
	}
	o.last = at
	out, ok := pilotHeaderDirection(o.tuple, header)
	if !ok || (out && meta.kind != pilotPacketOutgoing) || (!out && meta.kind != pilotPacketHost) {
		o.fail("header_or_direction")
		return false
	}
	c := &o.result.WAN
	if path == pilotTunnel {
		c = &o.result.Tunnel
	}
	if out {
		c.Out.add(header[53])
	} else {
		c.In.add(header[53])
	}
	o.received[path]++
	// Stop at the hard limit, conservatively mark incomplete even if this
	// was the final packet. Keep positive observations already counted.
	if o.received[0]+o.received[1] >= pilotObservationMax {
		o.fail("packet_limit")
	}
	return o.result.Issue == ""
}

// End is one-shot. Never turn an incomplete observation into a complete one
// by retrying with different statistics. Zero packets is merely zero observed.
func (o *pilotObserver) finish(at time.Time, stats [2]pilotFinalStats) pilotObservation {
	if o.finished {
		return o.result
	}
	o.finished = true
	if at.IsZero() || !at.After(o.start) || at.Before(o.last) || at.Sub(o.start) > pilotObservationMaxSpan {
		o.fail("observation_time")
	}
	for i, s := range stats {
		if o.indexes[i] == 0 {
			continue
		}
		if !s.valid || s.index != o.indexes[i] {
			o.fail("statistics_identity")
			continue
		}
		c := &o.result.WAN
		if i == int(pilotTunnel) {
			c = &o.result.Tunnel
		}
		c.KernelPackets, c.KernelDrops, c.StatsVerified = s.packets, s.drops, true
		if s.drops != 0 {
			o.fail("packet_loss")
		} else if s.packets != o.received[i] {
			o.fail("statistics_mismatch")
		}
	}
	o.result.Complete = o.result.Issue == ""
	return o.result
}
