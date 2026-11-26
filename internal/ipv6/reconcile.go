package ipv6

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const (
	FilterA = "NX6FA"
	FilterB = "NX6FB"
	MangleA = "NX6MA"
	MangleB = "NX6MB"
)

var priorityRE = regexp.MustCompile(`^\s*(1210[1-6]):\s`)

type Engine struct {
	Runner systemio.Runner
	LAN    string
}

func DefaultEngine(r systemio.Runner) Engine { return Engine{Runner: r, LAN: "br0"} }
func filterChain(s string) string            { return "NX6F" + s }
func markChain(s string) string              { return "NX6M" + s }
func (e Engine) run(ctx context.Context, cmd string, args ...string) error {
	out, err := e.Runner.Run(ctx, cmd, args...)
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", cmd, strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}
func (e Engine) read(ctx context.Context, cmd string, args ...string) (string, error) {
	out, err := e.Runner.Run(ctx, cmd, args...)
	if err != nil {
		return "", fmt.Errorf("%s %s: %w (%s)", cmd, strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return out, nil
}
func (e Engine) attached(ctx context.Context, table, parent, child string) (bool, error) {
	out, err := e.read(ctx, "ip6tables", "-t", table, "-S", parent)
	if err != nil {
		return false, err
	}
	count := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == "-A "+parent+" -j "+child {
			count++
		}
	}
	if count > 1 {
		return false, fmt.Errorf("duplicate jump to %s in %s/%s", child, table, parent)
	}
	return count == 1, nil
}
func (e Engine) active(ctx context.Context) (string, error) {
	f := ""
	m := ""
	for _, s := range []string{"A", "B"} {
		yes, err := e.attached(ctx, "filter", "FORWARD", filterChain(s))
		if err != nil {
			return "", err
		}
		if yes {
			f += s
		}
		yes, err = e.attached(ctx, "mangle", "PREROUTING", markChain(s))
		if err != nil {
			return "", err
		}
		if yes {
			m += s
		}
	}
	if f != m {
		return "", fmt.Errorf("NX6 filter/mangle active-slot mismatch (filter=%q mangle=%q), refusing unsafe mutation", f, m)
	}
	if len(f) > 1 {
		return "", fmt.Errorf("NX6 two active slots; refuse unsafe mutation")
	}
	return f, nil
}
func firstLine(s, parent string) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(line, "-A "+parent+" ") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}
func (e Engine) checkPriorities(ctx context.Context) (map[int]bool, error) {
	raw, err := e.read(ctx, "ip", "-6", "rule", "show")
	if err != nil {
		return nil, err
	}
	found := map[int]bool{}
	for _, line := range strings.Split(raw, "\n") {
		m := priorityRE.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		if found[n] {
			return nil, fmt.Errorf("duplicate policy at %d", n)
		}
		_, table, mark := policyIdentity(n)
		expected := fmt.Sprintf("%d: from all fwmark 0x%x/0x%x lookup %s", n, mark, MarkMask, table)
		if strings.Join(strings.Fields(line), " ") != expected {
			return nil, fmt.Errorf("reserved priority %d occupied by unexpected rule %q", n, line)
		}
		found[n] = true
	}
	return found, nil
}
func (e Engine) slotMatches(ctx context.Context, s string, targets []Target, present map[int]bool) (bool, error) {
	if s == "" {
		return false, nil
	}
	fw, err := e.read(ctx, "ip6tables", "-t", "filter", "-S", "FORWARD")
	if err != nil {
		return false, err
	}
	if firstLine(fw, "FORWARD") != "-A FORWARD -j "+filterChain(s) {
		return false, nil
	}
	mg, err := e.read(ctx, "ip6tables", "-t", "mangle", "-S", "PREROUTING")
	if err != nil {
		return false, err
	}
	if firstLine(mg, "PREROUTING") != "-A PREROUTING -j "+markChain(s) {
		return false, nil
	}
	guard, err := e.read(ctx, "ip6tables", "-t", "filter", "-S", filterChain(s))
	if err != nil {
		return false, err
	}
	marks, err := e.read(ctx, "ip6tables", "-t", "mangle", "-S", markChain(s))
	if err != nil {
		return false, err
	}
	guardCount, markCount := 0, 0
	for _, line := range strings.Split(guard, "\n") {
		if strings.HasPrefix(line, "-A ") {
			guardCount++
		}
	}
	for _, line := range strings.Split(marks, "\n") {
		if strings.HasPrefix(line, "-A ") {
			markCount++
		}
	}
	if guardCount != len(targets) || markCount != len(targets) {
		return false, nil
	}
	needed := TargetWGSet(targets)
	for n := FirstPriority; n <= LastPriority; n++ {
		dest, _, _ := policyIdentity(n)
		_, yes := needed[dest]
		if yes != present[n] {
			return false, nil
		}
	}
	for _, t := range targets {
		args := t.GuardArgs(filterChain(s), e.LAN)
		args[2] = "-C"
		if err := e.run(ctx, "ip6tables", args...); err != nil {
			return false, nil
		}
		args = t.MarkArgs(markChain(s), e.LAN)
		args[2] = "-C"
		if err := e.run(ctx, "ip6tables", args...); err != nil {
			return false, nil
		}
	}
	return true, nil
}
func (e Engine) ensureChain(ctx context.Context, table, chain string) error {
	_, err := e.Runner.Run(ctx, "ip6tables", "-t", table, "-S", chain)
	if err == nil {
		return nil
	}
	return e.run(ctx, "ip6tables", "-t", table, "-N", chain)
}
func (e Engine) resetDetached(ctx context.Context, s string) error {
	for _, t := range []struct{ table, chain string }{{"filter", filterChain(s)}, {"mangle", markChain(s)}} {
		if err := e.ensureChain(ctx, t.table, t.chain); err != nil {
			return err
		}
		if err := e.run(ctx, "ip6tables", "-t", t.table, "-F", t.chain); err != nil {
			return err
		}
	}
	return nil
}
func (e Engine) stage(ctx context.Context, s string, targets []Target) error {
	if err := e.resetDetached(ctx, s); err != nil {
		return err
	}
	for _, t := range targets {
		if err := e.run(ctx, "ip6tables", t.GuardArgs(filterChain(s), e.LAN)...); err != nil {
			return err
		}
	}
	return nil
}
func (e Engine) stageMarks(ctx context.Context, s string, targets []Target) error {
	for _, t := range targets {
		if err := e.run(ctx, "ip6tables", t.MarkArgs(markChain(s), e.LAN)...); err != nil {
			return err
		}
	}
	return nil
}
func (e Engine) legacyAbsent(ctx context.Context) error {
	for _, pair := range [][2]string{{"filter", "FORWARD"}, {"mangle", "PREROUTING"}} {
		raw, err := e.read(ctx, "ip6tables", "-t", pair[0], "-S", pair[1])
		if err != nil { return err }
		if strings.Contains(raw, "-j MWG6F") || strings.Contains(raw, "-j MWG6M") {
			return fmt.Errorf("active legacy MWG6 jump; refuse Nexus mutation")
		}
	}
	return nil
}
func (e Engine) Apply(ctx context.Context, targets []Target) error {
	if e.Runner == nil {
		return errors.New("nil runner")
	}
	if e.LAN == "" {
		return errors.New("empty LAN interface")
	}
	if err := validateTargets(targets); err != nil { return err }
	if err := e.legacyAbsent(ctx); err != nil { return err }
	present, err := e.checkPriorities(ctx)
	if err != nil {
		return err
	}
	old, err := e.active(ctx)
	if err != nil {
		return err
	}
	if yes, err := e.slotMatches(ctx, old, targets, present); err != nil {
		return err
	} else if yes {
		return nil
	}
	newSlot := "A"
	if old == "A" {
		newSlot = "B"
	}
	if err := e.stage(ctx, newSlot, targets); err != nil {
		return err
	}
	// Attach the full new forwarding guard before staging marks or policy.
	// A later failure leaves these destinations blocked from non-WG egress.
	if err := e.run(ctx, "ip6tables", "-t", "filter", "-I", "FORWARD", "1", "-j", filterChain(newSlot)); err != nil {
		return err
	}
	if err := e.stageMarks(ctx, newSlot, targets); err != nil {
		return err
	}
	needed := TargetWGSet(targets)
	for n := FirstPriority; n <= LastPriority; n++ {
		dest, _, _ := policyIdentity(n)
		target, ok := needed[dest]
		if !ok || present[n] {
			continue
		}
		if err := e.run(ctx, "ip", target.PolicyArgs()...); err != nil {
			return err
		}
	}
	if err := e.run(ctx, "ip6tables", "-t", "mangle", "-I", "PREROUTING", "1", "-j", markChain(newSlot)); err != nil {
		return err
	}
	if old != "" {
		if err := e.run(ctx, "ip6tables", "-t", "mangle", "-D", "PREROUTING", "-j", markChain(old)); err != nil {
			return err
		}
		if err := e.run(ctx, "ip6tables", "-t", "filter", "-D", "FORWARD", "-j", filterChain(old)); err != nil {
			return err
		}
	}
	for n := FirstPriority; n <= LastPriority; n++ {
		dest, table, mark := policyIdentity(n)
		if _, ok := needed[dest]; ok || !present[n] {
			continue
		}
		if err := e.run(ctx, "ip", "-6", "rule", "del", "pref", strconv.Itoa(n), "fwmark", fmt.Sprintf("0x%x/0x%x", mark, MarkMask), "lookup", table); err != nil {
			return err
		}
	}
	observed, err := e.checkPriorities(ctx)
	if err != nil {
		return err
	}
	if yes, err := e.slotMatches(ctx, newSlot, targets, observed); err != nil {
		return err
	} else if !yes {
		return fmt.Errorf("post-apply verification failed; inspect before retrying")
	}
	return nil
}
func (e Engine) Remove(ctx context.Context) error {
	if e.Runner == nil { return errors.New("nil runner") }
	if err := e.legacyAbsent(ctx); err != nil { return err }
	present, err := e.checkPriorities(ctx)
	if err != nil {
		return err
	}
	// Disable marking first, then detach policy and forwarding guards.
	for _, s := range []string{"A", "B"} {
		yes, err := e.attached(ctx, "mangle", "PREROUTING", markChain(s))
		if err != nil {
			return err
		}
		if yes {
			if err := e.run(ctx, "ip6tables", "-t", "mangle", "-D", "PREROUTING", "-j", markChain(s)); err != nil {
				return err
			}
		}
	}
	for n := FirstPriority; n <= LastPriority; n++ {
		_, table, mark := policyIdentity(n)
		if !present[n] {
			continue
		}
		if err := e.run(ctx, "ip", "-6", "rule", "del", "pref", strconv.Itoa(n), "fwmark", fmt.Sprintf("0x%x/0x%x", mark, MarkMask), "lookup", table); err != nil {
			return err
		}
	}
	for _, s := range []string{"A", "B"} {
		yes, err := e.attached(ctx, "filter", "FORWARD", filterChain(s))
		if err != nil {
			return err
		}
		if yes {
			if err := e.run(ctx, "ip6tables", "-t", "filter", "-D", "FORWARD", "-j", filterChain(s)); err != nil {
				return err
			}
		}
		for _, c := range []struct{ table, chain string }{{"filter", filterChain(s)}, {"mangle", markChain(s)}} {
			if _, err := e.Runner.Run(ctx, "ip6tables", "-t", c.table, "-S", c.chain); err == nil {
				if err := e.run(ctx, "ip6tables", "-t", c.table, "-F", c.chain); err != nil {
					return err
				}
				if err := e.run(ctx, "ip6tables", "-t", c.table, "-X", c.chain); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
func (e Engine) Status(ctx context.Context) (map[string]any, error) {
	rules, err := e.read(ctx, "ip", "-6", "rule", "show")
	if err != nil {
		return nil, err
	}
	f, err := e.read(ctx, "ip6tables", "-t", "filter", "-S", "FORWARD")
	if err != nil {
		return nil, err
	}
	m, err := e.read(ctx, "ip6tables", "-t", "mangle", "-S", "PREROUTING")
	if err != nil {
		return nil, err
	}
	slot, slotErr := e.active(ctx)
	status := map[string]any{"active_slot": slot, "ipv6_policy_rules": rules, "filter_forward": f, "mangle_prerouting": m}
	if slotErr != nil {
		status["warning"] = slotErr.Error()
	}
	return status, nil
}
