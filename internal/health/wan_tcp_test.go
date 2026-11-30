package health

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func wanTCPFixture(t *testing.T) (config.AdaptiveProfile, Sample, discovery.Snapshot) {
	t.Helper()
	p, err := config.Adaptive("balanced")
	if err != nil {
		t.Fatal(err)
	}
	w := discovery.Routes{Interface: "ppp0", ReadOK: true, Coverage: true, Raw: "default dev ppp0"}
	v := discovery.Snapshot{ObservedAt: 100, ObservationComplete: true, IntentFingerprint: "fixture", WAN4: w, WAN6: w}
	current := v
	current.ObservedAt = 130
	f := func(v4 bool) FamilyEvidence {
		out := FamilyEvidence{Interface: "ppp0", Metric: routing.Family{Health: decision.Up}}
		for _, target := range tcpTargets(v4) {
			out.TCP = append(out.TCP, TCPObservation{Target: target.String(), RouteVerified: true, Status: probe.TCPConnected})
		}
		return out
	}
	return p, Sample{Snapshot: v, Result: Result{StartedAt: 101, FinishedAt: 120, IntentFingerprint: "fixture",
		Evidence: []PathEvidence{{Name: "wan", IPv4: f(true), IPv6: f(false)}}}}, current
}

func TestFreshWANRouterTCPIndependentFamilies(t *testing.T) {
	for _, tc := range []struct {
		name string
		v4, v6 decision.Health
	}{
		{"healthy", decision.Up, decision.Up},
		{"v6_route_drift", decision.Up, decision.Unknown},
		{"v4_route_drift", decision.Unknown, decision.Up},
		{"v6_no_tcp", decision.Up, decision.Unknown},
		{"v6_single_success", decision.Up, decision.Unknown},
		{"v6_unverified_route", decision.Up, decision.Unknown},
		{"v6_wrong_target", decision.Up, decision.Unknown},
		{"v6_wrong_interface", decision.Up, decision.Unknown},
		{"v6_timeout_without_comparator", decision.Up, decision.Unknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s, current := wanTCPFixture(t)
			f := &s.Result.Evidence[0].IPv6
			switch tc.name {
			case "v6_route_drift":
				current.WAN6.Raw = "default via fe80::1 dev ppp0"
			case "v4_route_drift":
				current.WAN4.Raw = "default via 192.0.2.1 dev ppp0"
			case "v6_no_tcp":
				f.TCP = nil
			case "v6_single_success":
				f.TCP = f.TCP[:1]
			case "v6_unverified_route":
				f.TCP[0].RouteVerified = false
			case "v6_wrong_target":
				f.TCP[0].Target = f.TCP[1].Target
			case "v6_wrong_interface":
				f.Interface = "wgc1"
			case "v6_timeout_without_comparator":
				f.Metric.Health = decision.Unknown
				f.AllICMPLost = true
				for i := range f.TCP {
					f.TCP[i].Status = probe.TCPTimeout
				}
				for _, target := range p.TargetsIPv6 {
					f.Targets = append(f.Targets, TargetEvidence{Target: target, RouteVerified: true, Stats: &probe.PingStats{LossPercent: 100}})
				}
			}
			got, err := FreshWANRouterTCP(p, s, current, 130, 0, 300)
			if err != nil || got.IPv4 != tc.v4 || got.IPv6 != tc.v6 || got.FinishedUnix != 120 {
				t.Fatalf("got %+v / %v", got, err)
			}
		})
	}
}

func TestFreshWANRouterTCPCorroboratedLoss(t *testing.T) {
	p, s, current := wanTCPFixture(t)
	f := &s.Result.Evidence[0].IPv6
	other := *f
	other.Interface = "wgc1"
	other.TCP = append([]TCPObservation(nil), f.TCP...)
	f.Metric.Health = decision.Unknown
	f.AllICMPLost = true
	for i := range f.TCP {
		f.TCP[i].Status = probe.TCPTimeout
	}
	for _, target := range p.TargetsIPv6 {
		f.Targets = append(f.Targets, TargetEvidence{Target: target, RouteVerified: true, Stats: &probe.PingStats{LossPercent: 100}})
	}
	w := discovery.Routes{Interface: "wgc1", ReadOK: true, Coverage: true, Raw: "default dev wgc1"}
	// A positive comparator requires a successful handshake inventory read.
	s.Snapshot.Tunnels = []discovery.Tunnel{{Name: "wgc1", IPv6: w, HandshakeRead: true, HandshakeUnix: 99}}
	current.Tunnels = []discovery.Tunnel{{Name: "wgc1", IPv6: w, HandshakeRead: true, HandshakeUnix: 119}}
	s.Result.Evidence = append(s.Result.Evidence, PathEvidence{Name: "wgc1", IPv6: other})
	got, err := FreshWANRouterTCP(p, s, current, 130, 0, 300)
	if err != nil || got.IPv4 != decision.Up || got.IPv6 != decision.Down {
		t.Fatalf("got %+v / %v", got, err)
	}
	current.Tunnels[0].IPv6.Raw = "default via fe80::1 dev wgc1"
	got, err = FreshWANRouterTCP(p, s, current, 130, 0, 300)
	if err != nil || got.IPv6 != decision.Unknown {
		t.Fatalf("drifted comparator accepted: %+v / %v", got, err)
	}
	current.Tunnels[0].IPv6 = w
	current.Tunnels[0].HandshakeRead = false
	got, err = FreshWANRouterTCP(p, s, current, 130, 0, 300)
	if err != nil || got.IPv4 != decision.Up || got.IPv6 != decision.Unknown {
		t.Fatalf("comparator with unread handshake accepted: %+v / %v", got, err)
	}
	current.Tunnels[0].HandshakeRead = true
	got, err = FreshWANRouterTCP(p, s, current, 130, 0, 300)
	if err != nil || got.IPv4 != decision.Up || got.IPv6 != decision.Down {
		t.Fatalf("valid comparator not restored: %+v / %v", got, err)
	}
}

func TestFreshWANRouterTCPRejectsInvalidWindow(t *testing.T) {
	for _, name := range []string{"replay", "expired", "intent_changed", "duplicate_evidence", "missing_wan", "incomplete_discovery"} {
		t.Run(name, func(t *testing.T) {
			p, s, current := wanTCPFixture(t)
			now, last := int64(130), int64(0)
			switch name {
			case "replay":
				last = 120
			case "expired":
				now, current.ObservedAt = 500, 500
			case "intent_changed":
				current.IntentFingerprint = "other"
			case "duplicate_evidence":
				s.Result.Evidence = append(s.Result.Evidence, s.Result.Evidence[0])
			case "missing_wan":
				s.Result.Evidence = nil
			case "incomplete_discovery":
				current.ObservationComplete = false
			}
			got, err := FreshWANRouterTCP(p, s, current, now, last, 300)
			if err == nil || got.IPv4 != decision.Unknown || got.IPv6 != decision.Unknown || got.FinishedUnix != 0 {
				t.Fatalf("invalid window accepted: %+v / %v", got, err)
			}
		})
	}
}
