//go:build linux && (amd64 || arm64)

package measureproof

import (
	"net/netip"
	"testing"
	"time"
)

func observerFixture(t *testing.T) (*pilotObserver, []byte, []byte, time.Time) {
	t.Helper()
	s := time.Unix(100, 0)
	tuple := pilotPacketTuple{netip.MustParseAddrPort("[2001:db8::1234]:52345")}
	o := newPilotObserver(tuple, 4, 9, s)
	if o == nil {
		t.Fatal("invalid fixture")
	}
	return o, syntheticPilotPacket(tuple.local, pilotPacketTarget)[:pilotHeaderBytes], syntheticPilotPacket(pilotPacketTarget, tuple.local)[:pilotHeaderBytes], s
}

func observerStats(wan, tunnel uint32) [2]pilotFinalStats {
	return [2]pilotFinalStats{{4, wan, 0, true}, {9, tunnel, 0, true}}
}

func TestPilotObserverCounts(t *testing.T) {
	o, forward, reverse, start := observerFixture(t)
	for _, path := range []pilotPath{pilotWAN, pilotTunnel} {
		for _, flags := range []byte{2, 0x12, 4, 1, 0x10} {
			forward[53], reverse[53] = flags, flags
			if !o.observe(path, pilotPacketMeta{o.indexes[path], pilotEtherIPv6, pilotPacketOutgoing}, forward, start) || !o.observe(path, pilotPacketMeta{o.indexes[path], pilotEtherIPv6, pilotPacketHost}, reverse, start) {
				t.Fatal(o.result)
			}
		}
	}
	r := o.finish(start.Add(time.Second), observerStats(10, 10))
	want := pilotFlagCounts{5, 1, 1, 1, 1, 1}
	if !r.Complete || r.WAN.In != want || r.WAN.Out != want || r.Tunnel.In != want || r.Tunnel.Out != want {
		t.Fatal(r)
	}
	if o.observe(pilotWAN, pilotPacketMeta{4, pilotEtherIPv6, pilotPacketOutgoing}, forward, start.Add(time.Second)) || o.finish(start.Add(time.Second), observerStats(0, 0)) != r {
		t.Fatal("finished observer changed")
	}
}

func TestPilotObserverRejectsInvalid(t *testing.T) {
	for _, kind := range []string{"wrong-index", "cross-path", "unknown-path", "protocol", "incoming-outgoing", "unknown-kind", "short", "long", "foreign-tuple", "extension", "version", "offset", "payload", "before", "late", "backwards"} {
		t.Run(kind, func(t *testing.T) {
			o, forward, _, start := observerFixture(t)
			path, meta, at := pilotWAN, pilotPacketMeta{4, pilotEtherIPv6, pilotPacketOutgoing}, start
			switch kind {
			case "wrong-index":
				meta.index = 5
			case "cross-path":
				path = pilotTunnel
			case "unknown-path":
				path = 2
			case "protocol":
				meta.protocol = 0x800
			case "incoming-outgoing":
				meta.kind = pilotPacketHost
			case "unknown-kind":
				meta.kind = 3
			case "short":
				forward = forward[:53]
			case "long":
				forward = append(forward, 0)
			case "foreign-tuple":
				forward[43] ^= 1
			case "extension":
				forward[6] = 44
			case "version":
				forward[0] = 0x40
			case "offset":
				forward[52] = 0x40
			case "payload":
				forward[5] = 19
			case "before":
				at = start.Add(-time.Nanosecond)
			case "late":
				at = start.Add(pilotObservationMaxSpan + 1)
			case "backwards":
				o.last = start.Add(time.Second)
			}
			if o.observe(path, meta, forward, at) || o.result.Issue == "" || o.received != ([2]uint32{}) {
				t.Fatal(o.result)
			}
			if o.finish(start.Add(2*time.Second), observerStats(0, 0)).Complete {
				t.Fatal("invalid observation completed")
			}
		})
	}
}

func TestPilotObserverFinishEvidence(t *testing.T) {
	for _, kind := range []string{"zero", "loss", "queued", "missing", "replaced", "late", "zero-span"} {
		t.Run(kind, func(t *testing.T) {
			o, forward, _, start := observerFixture(t)
			stats := observerStats(0, 0)
			end := start.Add(time.Second)
			if kind != "zero" {
				if !o.observe(pilotWAN, pilotPacketMeta{4, pilotEtherIPv6, pilotPacketOutgoing}, forward, start) {
					t.Fatal(o.result)
				}
				stats[0].packets = 1
			}
			switch kind {
			case "loss":
				stats[0].drops = 1
			case "queued":
				stats[1].packets = 1
			case "missing":
				stats[1].valid = false
			case "replaced":
				stats[1].index = 10
			case "late":
				end = start.Add(pilotObservationMaxSpan + 1)
			case "zero-span":
				end = start
			}
			r := o.finish(end, stats)
			if r.Complete != (kind == "zero") || (kind != "zero" && r.WAN.Out.SYN != 1) {
				t.Fatal(r)
			}
			if kind == "loss" && (!r.WAN.StatsVerified || r.WAN.KernelDrops != 1) {
				t.Fatal("loss count discarded", r)
			}
			if (kind == "missing" || kind == "replaced") && r.Tunnel.StatsVerified {
				t.Fatal("unverified statistics adopted", r)
			}
			if o.finish(start.Add(time.Second), observerStats(1, 0)) != r {
				t.Fatal("reclassified after finalization")
			}
		})
	}
}

func TestPilotObserverLimitsAndIdentity(t *testing.T) {
	o, forward, _, start := observerFixture(t)
	for _, pair := range [][2]int{{0, 9}, {4, -1}, {4, 4}} {
		if newPilotObserver(o.tuple, pair[0], pair[1], start) != nil {
			t.Fatal(pair)
		}
	}
	if newPilotObserver(o.tuple, 4, 9, time.Time{}) != nil || newPilotObserver(pilotPacketTuple{}, 4, 9, start) != nil {
		t.Fatal("invalid start or tuple")
	}
	for i := 0; i < pilotObservationMax; i++ {
		if ok := o.observe(pilotTunnel, pilotPacketMeta{9, pilotEtherIPv6, pilotPacketOutgoing}, forward, start); ok != (i < pilotObservationMax-1) {
			t.Fatal(i, ok, o.result)
		}
	}
	if o.observe(pilotTunnel, pilotPacketMeta{9, pilotEtherIPv6, pilotPacketOutgoing}, forward, start) {
		t.Fatal("limit exceeded")
	}
	stats := observerStats(0, pilotObservationMax+1)
	stats[1].drops = 1
	r := o.finish(start.Add(time.Second), stats)
	if r.Complete || r.Issue != "packet_limit" || r.Tunnel.Out.Packets != pilotObservationMax || r.Tunnel.KernelDrops != 1 {
		t.Fatal(r)
	}
}
