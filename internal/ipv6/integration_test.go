package ipv6

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
)

type mockRouter struct {
	chains   map[string]map[string][]string
	rules    map[int]string
	calls    int
	failMark bool
}

func newMockRouter() *mockRouter {
	return &mockRouter{
		chains: map[string]map[string][]string{
			"filter": {"FORWARD": {"-A FORWARD -j NWFF", "-A FORWARD -j WGSF"}},
			"mangle": {"PREROUTING": {"-A PREROUTING -i wgc1 -j MARK --set-xmark 0x1/0x1"}},
		},
		rules: map[int]string{},
	}
}
func (r *mockRouter) Run(_ context.Context, cmd string, args ...string) (string, error) {
	r.calls++
	if cmd == "ip" {
		if strings.Join(args, " ") == "-6 rule show" {
			keys := make([]int, 0, len(r.rules))
			for k := range r.rules {
				keys = append(keys, k)
			}
			sort.Ints(keys)
			out := "0: from all lookup local\n"
			for _, k := range keys {
				out += fmt.Sprintf("%d: %s\n", k, r.rules[k])
			}
			return out + "32766: from all lookup main\n", nil
		}
		if len(args) == 9 && args[0] == "-6" && args[1] == "rule" && (args[2] == "add" || args[2] == "del") {
			n, err := strconv.Atoi(args[4])
			if err != nil {
				return "", err
			}
			row := "from all fwmark " + args[6] + " lookup " + args[8]
			if args[2] == "add" {
				if _, ok := r.rules[n]; ok {
					return "", errors.New("priority occupied")
				}
				r.rules[n] = row
			} else {
				if r.rules[n] != row {
					return "", errors.New("not our policy rule")
				}
				delete(r.rules, n)
			}
			return "", nil
		}
		return "", fmt.Errorf("unexpected ip %v", args)
	}
	if cmd != "ip6tables" {
		return "", fmt.Errorf("unexpected command %s", cmd)
	}
	if len(args) < 4 || args[0] != "-t" {
		return "", fmt.Errorf("unexpected ip6tables %v", args)
	}
	table, op, chain := args[1], args[2], args[3]
	byTable, ok := r.chains[table]
	if !ok {
		return "", fmt.Errorf("unknown table %s", table)
	}
	lines, exists := byTable[chain]
	switch op {
	case "-S":
		if !exists {
			return "", errors.New("chain absent")
		}
		return strings.Join(lines, "\n") + "\n", nil
	case "-N":
		if exists {
			return "", errors.New("chain exists")
		}
		byTable[chain] = []string{}
		return "", nil
	case "-F":
		if !exists {
			return "", errors.New("chain absent")
		}
		byTable[chain] = []string{}
		return "", nil
	case "-X":
		if !exists {
			return "", errors.New("chain absent")
		}
		delete(byTable, chain)
		return "", nil
	case "-A", "-C", "-D", "-I":
		if !exists {
			return "", errors.New("chain absent")
		}
		rest := args[4:]
		if op == "-I" {
			if len(rest) < 1 || rest[0] != "1" {
				return "", errors.New("unsupported insert")
			}
			rest = rest[1:]
		}
		if r.failMark && table == "mangle" && op == "-A" && strings.Contains(strings.Join(rest, " "), "--set-xmark") {
			r.failMark = false
			return "", errors.New("simulated mark append failure")
		}
		line := "-A " + chain + " " + strings.Join(rest, " ")
		switch op {
		case "-A":
			byTable[chain] = append(lines, line)
		case "-I":
			byTable[chain] = append([]string{line}, lines...)
		case "-C":
			for _, x := range lines {
				if x == line {
					return "", nil
				}
			}
			return "", errors.New("rule absent")
		case "-D":
			found := false
			for i, x := range lines {
				if x == line {
					byTable[chain] = append(lines[:i], lines[i+1:]...)
					found = true
					break
				}
			}
			if !found {
				return "", errors.New("rule absent")
			}
		}
		return "", nil
	default:
		return "", fmt.Errorf("unexpected iptables op %q", op)
	}
}
func targetsFor(t *testing.T, host ...inventory.Host) []Target {
	t.Helper()
	targets, err := BuildTargets(host)
	if err != nil {
		t.Fatal(err)
	}
	return targets
}
func TestApplyIdempotenceSwitchAndRemove(t *testing.T) {
	r := newMockRouter()
	e := DefaultEngine(r)
	ctx := context.Background()
	one := targetsFor(t, inventory.Host{IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1"})
	if err := e.Apply(ctx, one); err != nil {
		t.Fatal(err)
	}
	if len(r.rules) != 1 || r.rules[12101] == "" {
		t.Fatalf("rules after apply: %+v", r.rules)
	}
	if got := r.chains["filter"]["FORWARD"][0]; got != "-A FORWARD -j MWG6FA" {
		t.Fatal(got)
	}
	calls := r.calls
	if err := e.Apply(ctx, one); err != nil {
		t.Fatal(err)
	}
	if r.chains["filter"]["FORWARD"][0] != "-A FORWARD -j MWG6FA" {
		t.Fatal("idempotence changed active slot")
	}
	if r.calls-calls > 25 {
		t.Fatalf("idempotent apply made too many calls: %d", r.calls-calls)
	}
	two := targetsFor(t,
		inventory.Host{IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1"},
		inventory.Host{IPv4: "192.0.2.55", MAC: "02:00:00:00:00:55", Interface: "wgc2"},
	)
	if err := e.Apply(ctx, two); err != nil {
		t.Fatal(err)
	}
	if len(r.rules) != 2 || r.chains["filter"]["FORWARD"][0] != "-A FORWARD -j MWG6FB" {
		t.Fatalf("multi-target apply broken %+v", r.chains["filter"])
	}
	if err := e.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if len(r.rules) != 0 {
		t.Fatalf("policy rules not removed: %+v", r.rules)
	}
	if err := e.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.chains["filter"]["FORWARD"]) != 2 || len(r.chains["mangle"]["PREROUTING"]) != 1 {
		t.Fatalf("native Merlin rules were touched: %+v", r.chains)
	}
}
func TestFailClosedGuardBeforeFailedMark(t *testing.T) {
	r := newMockRouter()
	r.failMark = true
	e := DefaultEngine(r)
	one := targetsFor(t, inventory.Host{IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1"})
	if err := e.Apply(context.Background(), one); err == nil {
		t.Fatal("expected injected failure")
	}
	if got := r.chains["filter"]["FORWARD"][0]; got != "-A FORWARD -j MWG6FA" {
		t.Fatalf("no early guard after mark error: %q", got)
	}
	if len(r.chains["filter"]["MWG6FA"]) != 1 {
		t.Fatal("missing fail-closed MAC guard")
	}
	if err := e.Remove(context.Background()); err != nil {
		t.Fatalf("manual recovery failed: %v", err)
	}
}
func TestRejectForeignPriorityWithoutMutating(t *testing.T) {
	r := newMockRouter()
	r.rules[12101] = "from all lookup main"
	e := DefaultEngine(r)
	one := targetsFor(t, inventory.Host{IPv4: "192.0.2.43", MAC: "02:00:00:00:00:43", Interface: "wgc1"})
	if err := e.Apply(context.Background(), one); err == nil {
		t.Fatal("must refuse foreign priority")
	}
	if len(r.chains["filter"]["FORWARD"]) != 2 {
		t.Fatal("mutated existing filter in collision")
	}
}
