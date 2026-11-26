package routing

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func path(name string, h decision.Health, ms float64) Measurement {
	age := int64(10)
	f := Family{Health: h, AvgMS: ms}
	return Measurement{Name: name, IPv4: f, IPv6: f, HandshakeAgeSec: &age}
}

func device(current string) Device {
	return Device{IP: "192.0.2.10", MAC: "02:00:00:00:00:10", Base: "wgc1", Current: current}
}

func TestConfirmedFailureBypassesCooldownAndKeepsFamiliesTogether(t *testing.T) {
	p, _ := config.Adaptive("balanced")
	d := device("wgc1")
	d.State.LastSwitchUnix = 99
	in := Input{NowUnix: 100, Paths: []Measurement{path("wan", decision.Up, 25), path("wgc1", decision.Down, 0), path("wgc2", decision.Up, 40)}, Devices: []Device{d}}
	out, err := Build(p, in)
	if err != nil || out.Devices[0].IPv4Target != "wgc2" || out.Devices[0].IPv6Target != "wgc2" || out.ApplyEnabled {
		t.Fatalf("plan=%+v err=%v", out, err)
	}
	in.Paths[2].IPv6.Health = decision.Down
	out, err = Build(p, in)
	if err != nil || out.Devices[0].IPv4Target != "wan" || out.Devices[0].IPv6Target != "wan" {
		t.Fatalf("WAN plan=%+v err=%v", out, err)
	}
}

func TestUnknownDoesNotTriggerMutation(t *testing.T) {
	p, _ := config.Adaptive("performance")
	out, err := Build(p, Input{NowUnix: 100, Paths: []Measurement{path("wan", decision.Up, 20), path("wgc1", decision.Unknown, 0)}, Devices: []Device{device("wgc1")}})
	if err != nil || out.Devices[0].Decision.Verified || out.Devices[0].Decision.Destination != "wgc1" {
		t.Fatalf("plan=%+v err=%v", out, err)
	}
}

func TestWANRecoveryAllowsHealthyVPNWithinTolerance(t *testing.T) {
	p, _ := config.Adaptive("balanced")
	d := device("wan")
	d.State.WANGoodVPNRuns = p.Policy.VPNBackStableRuns - 1
	out, err := Build(p, Input{NowUnix: 1000, Paths: []Measurement{path("wan", decision.Up, 30), path("wgc1", decision.Up, 35)}, Devices: []Device{d}})
	if err != nil || out.Devices[0].Decision.Destination != "wgc1" {
		t.Fatalf("plan=%+v err=%v", out, err)
	}
}

func TestWorseFamilyControlsRankAndDuplicateMACRefused(t *testing.T) {
	p, _ := config.Adaptive("stability")
	a := path("wgc1", decision.Up, 10)
	a.IPv6.AvgMS = 100
	in := Input{NowUnix: 100, Paths: []Measurement{a, path("wgc2", decision.Up, 50), path("wan", decision.Up, 75)}, Devices: []Device{device("wgc1")}}
	out, err := Build(p, in)
	if err != nil || out.Ranking[0].Name != "wgc2" {
		t.Fatalf("plan=%+v err=%v", out, err)
	}
	d := device("wgc1")
	d.IP = "192.0.2.11"
	in.Devices = append(in.Devices, d)
	if _, err := Build(p, in); err == nil {
		t.Fatal("duplicate MAC accepted")
	}
}
