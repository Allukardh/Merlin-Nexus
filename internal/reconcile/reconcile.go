package reconcile

import (
	"context"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/iprule"
	"github.com/Allukardh/Merlin-Nexus/internal/merlin"
	"github.com/Allukardh/Merlin-Nexus/internal/state"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const (
	PriorityStart = 9000
	PriorityEnd   = 9999
)

type OpType string

const (
	OpAdd    OpType = "add"
	OpDelete OpType = "delete"
	OpUpdate OpType = "update"
)

type Operation struct {
	Type   OpType           `json:"type"`
	Before *state.OwnedRule `json:"before,omitempty"`
	After  *state.OwnedRule `json:"after,omitempty"`
	Reason string           `json:"reason"`
}

type Plan struct {
	Desired    map[string]state.OwnedRule `json:"desired,omitempty"`
	Operations []Operation                `json:"operations,omitempty"`
}

func Build(plan merlin.Plan, prior state.Runtime) (Plan, error) {
	if err := validateInspection(plan.Inspection); err != nil {
		return Plan{}, err
	}
	if err := validateObservedRules(plan.Inspection.IPRules, plan.Inspection.ManagedDevices, prior.OwnedRules); err != nil {
		return Plan{}, err
	}

	targets := make(map[string]string)
	for _, dev := range plan.Devices {
		target, err := effectiveTarget(dev)
		if err != nil {
			return Plan{}, err
		}
		base := strings.ToLower(dev.BaseInterface)
		if target != base {
			targets[dev.IP] = target
		}
	}

	allocated, err := allocate(targets, prior.OwnedRules)
	if err != nil {
		return Plan{}, err
	}

	out := Plan{Desired: allocated}
	ips := unionIPs(prior.OwnedRules, allocated)
	for _, ip := range ips {
		before, hadBefore := prior.OwnedRules[ip]
		after, hasAfter := allocated[ip]
		switch {
		case !hadBefore && hasAfter:
			a := after
			out.Operations = append(out.Operations, Operation{Type: OpAdd, After: &a, Reason: "override_required"})
		case hadBefore && !hasAfter:
			b := before
			out.Operations = append(out.Operations, Operation{Type: OpDelete, Before: &b, Reason: "base_route_or_unmanaged"})
		case hadBefore && hasAfter && before != after:
			b, a := before, after
			out.Operations = append(out.Operations, Operation{Type: OpUpdate, Before: &b, After: &a, Reason: "effective_route_changed"})
		}
	}
	return out, nil
}

func Apply(ctx context.Context, runner systemio.Runner, prior state.Runtime, plan Plan) error {
	if err := verifyOwnedSnapshot(ctx, runner, prior.OwnedRules); err != nil {
		return err
	}

	for _, op := range plan.Operations {
		if err := applyOperation(ctx, runner, op); err != nil {
			restoreErr := restore(ctx, runner, prior.OwnedRules, plan.Desired)
			if restoreErr != nil {
				return fmt.Errorf("%w; rollback failed: %v", err, restoreErr)
			}
			return err
		}
	}

	if err := verifyOwnedSnapshot(ctx, runner, plan.Desired); err != nil {
		restoreErr := restore(ctx, runner, prior.OwnedRules, plan.Desired)
		if restoreErr != nil {
			return fmt.Errorf("post-apply verification failed: %v; rollback failed: %v", err, restoreErr)
		}
		return fmt.Errorf("post-apply verification failed: %w", err)
	}
	_, _ = runner.Run(ctx, "ip", "route", "flush", "cache")
	return nil
}

// Rollback restores the last verified AVP-owned kernel-rule snapshot.
func Rollback(ctx context.Context, runner systemio.Runner, prior, desired map[string]state.OwnedRule) error {
	return restore(ctx, runner, prior, desired)
}

// ClearOwned removes the currently owned AVP overrides after verifying that
// the kernel still matches the ownership ledger. Merlin's VPN Director rules
// are untouched, so devices immediately fall back to their configured base.
func ClearOwned(ctx context.Context, runner systemio.Runner, owned map[string]state.OwnedRule) error {
	if err := verifyOwnedSnapshot(ctx, runner, owned); err != nil {
		return fmt.Errorf("refuse restore-base from untrusted kernel state: %w", err)
	}
	return restore(ctx, runner, map[string]state.OwnedRule{}, owned)
}

func effectiveTarget(dev merlin.DevicePlan) (string, error) {
	target := ""
	switch dev.CurrentMode {
	case decision.ModeWAN:
		target = "main"
	case decision.ModeVPN:
		target = strings.ToLower(dev.CurrentVPN)
	default:
		return "", fmt.Errorf("device %s has unknown current mode %q", dev.IP, dev.CurrentMode)
	}

	switch dev.Decision.Action {
	case decision.ActionNone:
	case decision.ActionFallbackWAN:
		target = "main"
	case decision.ActionSwitchVPN, decision.ActionReturnVPN, decision.ActionReturnDefault:
		target = strings.ToLower(dev.Decision.To)
	default:
		return "", fmt.Errorf("device %s has unsupported action %q", dev.IP, dev.Decision.Action)
	}

	if target == "" {
		return "", fmt.Errorf("device %s resolved to empty target", dev.IP)
	}
	if target != "main" && !strings.HasPrefix(target, "wgc") {
		return "", fmt.Errorf("device %s resolved to unsupported target %q", dev.IP, target)
	}
	return target, nil
}

func allocate(targets map[string]string, prior map[string]state.OwnedRule) (map[string]state.OwnedRule, error) {
	if len(targets) > PriorityEnd-PriorityStart+1 {
		return nil, fmt.Errorf("too many AVP overrides for reserved priority range")
	}
	ips := make([]string, 0, len(targets))
	for ip := range targets {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	used := map[int]bool{}
	out := make(map[string]state.OwnedRule, len(ips))

	for _, ip := range ips {
		if old, ok := prior[ip]; ok && old.Priority >= PriorityStart && old.Priority <= PriorityEnd && !used[old.Priority] {
			old.IP = ip
			old.Table = targets[ip]
			out[ip] = old
			used[old.Priority] = true
		}
	}

	for _, ip := range ips {
		if _, ok := out[ip]; ok {
			continue
		}
		start := hashedPriority(ip)
		pref := start
		for {
			if !used[pref] {
				used[pref] = true
				out[ip] = state.OwnedRule{Priority: pref, IP: ip, Table: targets[ip]}
				break
			}
			pref++
			if pref > PriorityEnd {
				pref = PriorityStart
			}
			if pref == start {
				return nil, fmt.Errorf("AVP priority range exhausted")
			}
		}
	}
	return out, nil
}

func hashedPriority(ip string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(ip))
	width := uint32(PriorityEnd - PriorityStart + 1)
	return PriorityStart + int(h.Sum32()%width)
}

func validateInspection(s merlin.Snapshot) error {
	if s.VPNDirectorPath == "" {
		return fmt.Errorf("VPN Director source is unavailable")
	}
	for _, warning := range s.Warnings {
		if strings.HasPrefix(warning, "vpn_director_") || strings.HasPrefix(warning, "ip_rule_") {
			return fmt.Errorf("unsafe inspection warning: %s", warning)
		}
	}
	if len(s.IPRules) == 0 {
		return fmt.Errorf("kernel policy rules are unavailable")
	}
	return nil
}

func validateObservedRules(rules []iprule.Rule, devices []merlin.Device, owned map[string]state.OwnedRule) error {
	expectedByPref := map[int]state.OwnedRule{}
	for ip, rule := range owned {
		if rule.Priority < PriorityStart || rule.Priority > PriorityEnd {
			return fmt.Errorf("state contains out-of-range owned priority %d", rule.Priority)
		}
		if rule.IP != ip {
			return fmt.Errorf("state owned-rule key/IP mismatch for %s", ip)
		}
		if _, duplicate := expectedByPref[rule.Priority]; duplicate {
			return fmt.Errorf("state contains duplicate owned priority %d", rule.Priority)
		}
		expectedByPref[rule.Priority] = rule
	}

	seenOwned := map[int]bool{}
	for _, rule := range rules {
		if rule.Priority >= PriorityStart && rule.Priority <= PriorityEnd {
			expected, ok := expectedByPref[rule.Priority]
			if !ok || expected.IP != trimHostPrefix(rule.From) || expected.Table != strings.ToLower(rule.Table) {
				return fmt.Errorf("foreign or drifted rule occupies AVP priority %d", rule.Priority)
			}
			seenOwned[rule.Priority] = true
		}
	}
	for pref := range expectedByPref {
		if !seenOwned[pref] {
			return fmt.Errorf("owned AVP rule at priority %d is missing from kernel", pref)
		}
	}

	for _, dev := range devices {
		for _, rule := range dev.MatchingRules {
			if rule.Priority < PriorityStart && trimHostPrefix(rule.From) == dev.IP {
				return fmt.Errorf("higher-precedence foreign rule for %s at priority %d", dev.IP, rule.Priority)
			}
		}
	}
	return nil
}

func verifyOwnedSnapshot(ctx context.Context, runner systemio.Runner, want map[string]state.OwnedRule) error {
	out, err := runner.Run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return fmt.Errorf("read ip rules: %w", err)
	}
	rules, err := iprule.Parse(strings.NewReader(out))
	if err != nil {
		return err
	}
	got := map[string]state.OwnedRule{}
	for _, rule := range rules {
		if rule.Priority < PriorityStart || rule.Priority > PriorityEnd {
			continue
		}
		ip := trimHostPrefix(rule.From)
		if ip == "" {
			return fmt.Errorf("unexpected AVP-range rule at priority %d", rule.Priority)
		}
		if _, duplicate := got[ip]; duplicate {
			return fmt.Errorf("duplicate AVP-range rule for %s", ip)
		}
		got[ip] = state.OwnedRule{Priority: rule.Priority, IP: ip, Table: strings.ToLower(rule.Table)}
	}
	if len(got) != len(want) {
		return fmt.Errorf("AVP-owned rule count mismatch: got %d want %d", len(got), len(want))
	}
	for ip, expected := range want {
		if actual, ok := got[ip]; !ok || actual != expected {
			return fmt.Errorf("AVP-owned rule mismatch for %s: got %+v want %+v", ip, actual, expected)
		}
	}
	return nil
}

func applyOperation(ctx context.Context, runner systemio.Runner, op Operation) error {
	switch op.Type {
	case OpAdd:
		return addRule(ctx, runner, *op.After)
	case OpDelete:
		return delRule(ctx, runner, *op.Before)
	case OpUpdate:
		if err := delRule(ctx, runner, *op.Before); err != nil {
			return err
		}
		if err := addRule(ctx, runner, *op.After); err != nil {
			_ = addRule(ctx, runner, *op.Before)
			return err
		}
		return nil
	default:
		return fmt.Errorf("unsupported reconcile operation %q", op.Type)
	}
}

func addRule(ctx context.Context, runner systemio.Runner, rule state.OwnedRule) error {
	_, err := runner.Run(ctx, "ip", "rule", "add", "pref", fmt.Sprint(rule.Priority), "from", rule.IP, "lookup", rule.Table)
	if err != nil {
		return fmt.Errorf("add AVP rule %+v: %w", rule, err)
	}
	return nil
}

func delRule(ctx context.Context, runner systemio.Runner, rule state.OwnedRule) error {
	_, err := runner.Run(ctx, "ip", "rule", "del", "pref", fmt.Sprint(rule.Priority))
	if err != nil {
		return fmt.Errorf("delete AVP rule %+v: %w", rule, err)
	}
	return nil
}

func restore(ctx context.Context, runner systemio.Runner, prior, desired map[string]state.OwnedRule) error {
	prefs := map[int]bool{}
	for _, rule := range prior {
		prefs[rule.Priority] = true
	}
	for _, rule := range desired {
		prefs[rule.Priority] = true
	}
	list := make([]int, 0, len(prefs))
	for pref := range prefs {
		list = append(list, pref)
	}
	sort.Ints(list)
	for _, pref := range list {
		_, _ = runner.Run(ctx, "ip", "rule", "del", "pref", fmt.Sprint(pref))
	}
	ips := make([]string, 0, len(prior))
	for ip := range prior {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		if err := addRule(ctx, runner, prior[ip]); err != nil {
			return err
		}
	}
	_, _ = runner.Run(ctx, "ip", "route", "flush", "cache")
	return verifyOwnedSnapshot(ctx, runner, prior)
}

func unionIPs(a, b map[string]state.OwnedRule) []string {
	seen := map[string]bool{}
	for ip := range a {
		seen[ip] = true
	}
	for ip := range b {
		seen[ip] = true
	}
	ips := make([]string, 0, len(seen))
	for ip := range seen {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	return ips
}

func trimHostPrefix(from string) string {
	return strings.TrimSuffix(from, "/32")
}
