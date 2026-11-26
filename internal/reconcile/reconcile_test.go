package reconcile

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/iprule"
	"github.com/Allukardh/Merlin-Nexus/internal/merlin"
	"github.com/Allukardh/Merlin-Nexus/internal/state"
)

func basePlan() merlin.Plan {
	return merlin.Plan{
		Inspection: merlin.Snapshot{
			VPNDirectorPath: merlin.VPNDirectorPrimary,
			ManagedDevices: []merlin.Device{{
				Label:         "Laptop",
				IP:            "192.0.2.44",
				BaseInterface: "wgc1",
				MatchingRules: []iprule.Rule{{Priority: 11210, From: "192.0.2.44", Table: "wgc1"}},
			}},
			IPRules: []iprule.Rule{
				{Priority: 0, From: "all", Table: "local"},
				{Priority: 11210, From: "192.0.2.44", Table: "wgc1"},
				{Priority: 32766, From: "all", Table: "main"},
			},
		},
		Devices: []merlin.DevicePlan{{
			Label:         "Laptop",
			IP:            "192.0.2.44",
			BaseInterface: "wgc1",
			CurrentMode:   decision.ModeVPN,
			CurrentVPN:    "wgc1",
			CurrentSource: "ip_rule:11210",
			Decision:      decision.Result{Action: decision.ActionNone},
		}},
	}
}

func TestBuildNoOverrideWhenEffectiveRouteIsBase(t *testing.T) {
	got, err := Build(basePlan(), state.Empty())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if len(got.Desired) != 0 || len(got.Operations) != 0 {
		t.Fatalf("Build() = %+v", got)
	}
}

func TestBuildAlternateVPNCreatesOverride(t *testing.T) {
	p := basePlan()
	p.Devices[0].Decision = decision.Result{Action: decision.ActionSwitchVPN, To: "wgc2"}

	got, err := Build(p, state.Empty())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	rule, ok := got.Desired["192.0.2.44"]
	if !ok || rule.Table != "wgc2" || rule.Priority < PriorityStart || rule.Priority > PriorityEnd {
		t.Fatalf("desired = %+v", got.Desired)
	}
	if len(got.Operations) != 1 || got.Operations[0].Type != OpAdd {
		t.Fatalf("operations = %+v", got.Operations)
	}
}

func TestBuildWANFallbackUsesMainOverride(t *testing.T) {
	p := basePlan()
	p.Devices[0].Decision = decision.Result{Action: decision.ActionFallbackWAN, To: "wan"}

	got, err := Build(p, state.Empty())
	if err != nil {
		t.Fatalf("Build() error = %v", err)
	}
	if got.Desired["192.0.2.44"].Table != "main" {
		t.Fatalf("desired = %+v", got.Desired)
	}
}

func TestBuildRejectsForeignRuleInsideReservedRange(t *testing.T) {
	p := basePlan()
	p.Inspection.IPRules = append(p.Inspection.IPRules, iprule.Rule{Priority: 9555, From: "198.51.100.10", Table: "main"})
	if _, err := Build(p, state.Empty()); err == nil {
		t.Fatal("Build() error = nil, want reserved-range conflict")
	}
}

func TestBuildRejectsHigherPrecedenceForeignRuleForManagedDevice(t *testing.T) {
	p := basePlan()
	foreign := iprule.Rule{Priority: 8000, From: "192.0.2.44", Table: "main"}
	p.Inspection.IPRules = append(p.Inspection.IPRules, foreign)
	p.Inspection.ManagedDevices[0].MatchingRules = append([]iprule.Rule{foreign}, p.Inspection.ManagedDevices[0].MatchingRules...)
	if _, err := Build(p, state.Empty()); err == nil {
		t.Fatal("Build() error = nil, want higher-precedence conflict")
	}
}

func TestAllocateKeepsOwnedPriorityAndIsOrderIndependent(t *testing.T) {
	prior := map[string]state.OwnedRule{
		"192.0.2.44": {Priority: 9123, IP: "192.0.2.44", Table: "wgc2"},
	}
	a, err := allocate(map[string]string{"192.0.2.44": "wgc3", "192.0.2.10": "wgc2"}, prior)
	if err != nil {
		t.Fatal(err)
	}
	b, err := allocate(map[string]string{"192.0.2.10": "wgc2", "192.0.2.44": "wgc3"}, prior)
	if err != nil {
		t.Fatal(err)
	}
	if a["192.0.2.44"].Priority != 9123 || b["192.0.2.44"].Priority != 9123 {
		t.Fatalf("owned priority not preserved: a=%+v b=%+v", a, b)
	}
	if a["192.0.2.10"] != b["192.0.2.10"] {
		t.Fatalf("allocation depends on map order: a=%+v b=%+v", a, b)
	}
}

type ruleRunner struct {
	rules       map[int]state.OwnedRule
	failAddOnce bool
}

func (r *ruleRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	if name != "ip" {
		return "", fmt.Errorf("unexpected command %s", name)
	}
	if len(args) == 3 && args[0] == "-4" && args[1] == "rule" && args[2] == "show" {
		var prefs []int
		for pref := range r.rules {
			prefs = append(prefs, pref)
		}
		sort.Ints(prefs)
		var b strings.Builder
		b.WriteString("0: from all lookup local\n")
		for _, pref := range prefs {
			rule := r.rules[pref]
			fmt.Fprintf(&b, "%d: from %s lookup %s\n", pref, rule.IP, rule.Table)
		}
		b.WriteString("32766: from all lookup main\n")
		return b.String(), nil
	}
	if len(args) >= 2 && args[0] == "route" && args[1] == "flush" {
		return "", nil
	}
	if len(args) >= 3 && args[0] == "rule" && args[1] == "del" && args[2] == "pref" {
		pref, _ := strconv.Atoi(args[3])
		if _, ok := r.rules[pref]; !ok {
			return "", errors.New("rule not found")
		}
		delete(r.rules, pref)
		return "", nil
	}
	if len(args) >= 8 && args[0] == "rule" && args[1] == "add" && args[2] == "pref" {
		if r.failAddOnce {
			r.failAddOnce = false
			return "", errors.New("injected add failure")
		}
		pref, _ := strconv.Atoi(args[3])
		r.rules[pref] = state.OwnedRule{Priority: pref, IP: args[5], Table: args[7]}
		return "", nil
	}
	return "", fmt.Errorf("unexpected ip args: %v", args)
}

func TestApplyAndVerify(t *testing.T) {
	prior := state.Empty()
	desired := state.OwnedRule{Priority: 9123, IP: "192.0.2.44", Table: "wgc2"}
	plan := Plan{
		Desired:    map[string]state.OwnedRule{"192.0.2.44": desired},
		Operations: []Operation{{Type: OpAdd, After: &desired, Reason: "test"}},
	}
	runner := &ruleRunner{rules: map[int]state.OwnedRule{}}
	if err := Apply(context.Background(), runner, prior, plan); err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	if got := runner.rules[9123]; got != desired {
		t.Fatalf("rule = %+v, want %+v", got, desired)
	}
}

func TestApplyRollbackOnUpdateFailure(t *testing.T) {
	old := state.OwnedRule{Priority: 9123, IP: "192.0.2.44", Table: "wgc2"}
	newRule := state.OwnedRule{Priority: 9123, IP: "192.0.2.44", Table: "wgc3"}
	prior := state.Empty()
	prior.OwnedRules["192.0.2.44"] = old
	plan := Plan{
		Desired:    map[string]state.OwnedRule{"192.0.2.44": newRule},
		Operations: []Operation{{Type: OpUpdate, Before: &old, After: &newRule, Reason: "test"}},
	}
	runner := &ruleRunner{rules: map[int]state.OwnedRule{9123: old}, failAddOnce: true}
	if err := Apply(context.Background(), runner, prior, plan); err == nil {
		t.Fatal("Apply() error = nil, want injected failure")
	}
	if got := runner.rules[9123]; got != old {
		t.Fatalf("rollback rule = %+v, want %+v", got, old)
	}
}

func TestClearOwnedRestoresBase(t *testing.T) {
	owned := map[string]state.OwnedRule{
		"192.0.2.44": {Priority: 9123, IP: "192.0.2.44", Table: "wgc2"},
	}
	runner := &ruleRunner{rules: map[int]state.OwnedRule{
		9123: owned["192.0.2.44"],
	}}
	if err := ClearOwned(context.Background(), runner, owned); err != nil {
		t.Fatalf("ClearOwned() error = %v", err)
	}
	if len(runner.rules) != 0 {
		t.Fatalf("rules after ClearOwned = %+v", runner.rules)
	}
}

func TestClearOwnedRefusesDrift(t *testing.T) {
	owned := map[string]state.OwnedRule{
		"192.0.2.44": {Priority: 9123, IP: "192.0.2.44", Table: "wgc2"},
	}
	foreign := state.OwnedRule{Priority: 9123, IP: "198.51.100.77", Table: "main"}
	runner := &ruleRunner{rules: map[int]state.OwnedRule{9123: foreign}}
	if err := ClearOwned(context.Background(), runner, owned); err == nil {
		t.Fatal("ClearOwned() error = nil, want drift refusal")
	}
	if got := runner.rules[9123]; got != foreign {
		t.Fatalf("foreign rule changed: got %+v want %+v", got, foreign)
	}
}
