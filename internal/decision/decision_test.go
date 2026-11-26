package decision

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
)

func vpn(name string, score float64) Candidate {
	return Candidate{Name: name, Score: score, Available: true}
}

func unavailable(name string) Candidate {
	return Candidate{Name: name, Available: false}
}

func TestVPNToVPNMarginAndCooldown(t *testing.T) {
	p := config.LegacyBalanced()
	base := Snapshot{
		NowUnix:    10_000,
		Mode:       ModeVPN,
		CurrentVPN: "wgc1",
		WAN:        vpn("wan", 50),
		VPNs:       []Candidate{vpn("wgc1", 30), vpn("wgc2", 16)},
	}

	if got := Evaluate(p, base); got.Action != ActionNone {
		t.Fatalf("below margin action = %s, want none", got.Action)
	}

	atMargin := base
	atMargin.VPNs = []Candidate{vpn("wgc1", 31), vpn("wgc2", 16)}
	if got := Evaluate(p, atMargin); got.Action != ActionSwitchVPN || got.To != "wgc2" {
		t.Fatalf("at margin result = %+v", got)
	}

	cooldown := atMargin
	cooldown.State.LastSwitchUnix = cooldown.NowUnix - 100
	if got := Evaluate(p, cooldown); got.Action != ActionNone || got.Reason != "cooldown_active" {
		t.Fatalf("cooldown result = %+v", got)
	}
}

func TestCurrentUnavailableSwitchesImmediatelyWhenCooldownAllows(t *testing.T) {
	p := config.LegacyBalanced()
	got := Evaluate(p, Snapshot{
		NowUnix:    10_000,
		Mode:       ModeVPN,
		CurrentVPN: "wgc1",
		WAN:        vpn("wan", 40),
		VPNs:       []Candidate{unavailable("wgc1"), vpn("wgc2", 20)},
	})
	if got.Action != ActionSwitchVPN || got.To != "wgc2" {
		t.Fatalf("result = %+v", got)
	}
}

func TestWANFallbackRequiresStableRuns(t *testing.T) {
	p := config.LegacyBalanced()
	state := State{}
	for run := 1; run <= p.WANStableRuns; run++ {
		got := Evaluate(p, Snapshot{
			NowUnix:    int64(10_000 + run),
			Mode:       ModeVPN,
			CurrentVPN: "wgc1",
			WAN:        vpn("wan", 20),
			VPNs:       []Candidate{vpn("wgc1", 45)},
			State:      state,
		})
		state = got.State
		if run < p.WANStableRuns && got.Action != ActionNone {
			t.Fatalf("run %d action = %s, want none", run, got.Action)
		}
		if run == p.WANStableRuns && got.Action != ActionFallbackWAN {
			t.Fatalf("run %d result = %+v", run, got)
		}
	}
}

func TestWANReturnRequiresStableRuns(t *testing.T) {
	p := config.LegacyBalanced()
	state := State{}
	for run := 1; run <= p.VPNBackStableRuns; run++ {
		got := Evaluate(p, Snapshot{
			NowUnix: int64(20_000 + run),
			Mode:    ModeWAN,
			WAN:     vpn("wan", 40),
			VPNs:    []Candidate{vpn("wgc1", 20)},
			State:   state,
		})
		state = got.State
		if run < p.VPNBackStableRuns && got.Action != ActionNone {
			t.Fatalf("run %d action = %s, want none", run, got.Action)
		}
		if run == p.VPNBackStableRuns && (got.Action != ActionReturnVPN || got.To != "wgc1") {
			t.Fatalf("run %d result = %+v", run, got)
		}
	}
}

func TestReturnDefaultRequiresDelayMarginAndStableRuns(t *testing.T) {
	p := config.LegacyBalanced()
	state := State{LastSwitchUnix: 10_000}
	now := state.LastSwitchUnix + p.ReturnDefaultDelaySec
	for run := 1; run <= p.ReturnDefaultStableRuns; run++ {
		got := Evaluate(p, Snapshot{
			NowUnix:    now + int64(run),
			Mode:       ModeVPN,
			CurrentVPN: "wgc2",
			WAN:        vpn("wan", 100),
			VPNs:       []Candidate{vpn("wgc1", 20), vpn("wgc2", 25)},
			State:      state,
		})
		state = got.State
		if run < p.ReturnDefaultStableRuns && got.Action != ActionNone {
			t.Fatalf("run %d action = %s, want none", run, got.Action)
		}
		if run == p.ReturnDefaultStableRuns && (got.Action != ActionReturnDefault || got.To != "wgc1") {
			t.Fatalf("run %d result = %+v", run, got)
		}
	}
}

func TestQuarantineAfterConsecutiveDegradedRuns(t *testing.T) {
	p := config.LegacyBalanced()
	state := State{}
	var got Result
	for run := 1; run <= p.QuarantineRuns; run++ {
		got = Evaluate(p, Snapshot{
			NowUnix:    int64(30_000 + run),
			Mode:       ModeVPN,
			CurrentVPN: "wgc2",
			WAN:        vpn("wan", 500),
			VPNs:       []Candidate{vpn("wgc1", 130), vpn("wgc2", 140)},
			State:      state,
		})
		state = got.State
	}
	if state.QuarantineUntil["wgc1"] == 0 || state.QuarantineUntil["wgc2"] == 0 {
		t.Fatalf("expected quarantines, state = %+v", state)
	}
	if got.BestVPN == nil || got.BestVPN.Name != "wgc1" {
		t.Fatalf("all quarantined must keep least-bad candidate, result = %+v", got)
	}
}
