package measureproof

import (
	"context"
	"strings"
	"time"
)

// A projected policy is a comparison of independently read IPv6 policy
// bytes, not the historical pilotAudit digest. Route-get results, tunnel
// transport, socket state and continuous enforcement remain separate.
type pilotGuardPolicyEvidence struct {
	baseline, current [32]byte
	boot string
	index uint32
	rpdb pilotShape
	guard pilotGuardChainEvidence
}

// Strip only rows proven by the complete strict chain projection. Preserve
// every other byte including order, whitespace and final newline. Partial
// installation cannot be treated as an absent guard.
func projectPilotGuardFilter(raw string) (string, pilotGuardChainEvidence, error) {
	g, err := projectPilotGuardChain(raw)
	if err != nil || (g.state != pilotGuardChainAbsent && g.state != pilotGuardChainExact) {
		return "", pilotGuardChainEvidence{}, errPilotAudit
	}
	if g.state == pilotGuardChainAbsent {
		return raw, g, nil
	}
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	removed := 0
	for _, line := range lines {
		// The validated projection established that every namespace
		// occurrence is one of the unique declaration, jump and DROP.
		if strings.Contains(line, pilotGuardChainPrefix) {
			removed++
			continue
		}
		kept = append(kept, line)
	}
	baseline := strings.Join(kept, "\n")
	absent, e := projectPilotGuardChain(baseline)
	if removed != 3 || e != nil || absent.state != pilotGuardChainAbsent ||
		absent.hook != g.hook || absent.position != g.position {
		return "", pilotGuardChainEvidence{}, errPilotAudit
	}
	return baseline, g, nil
}

// Require a recognized full RPDB shape; drop only the known intermediate
// rows, preserving the original local/main rows exactly. Never approximate
// historical route-get output or treat this as ownership of an overlay.
func projectPilotGuardRPDB(raw string) (string, pilotShape, error) {
	shape := pilotShapeOf(raw)
	if shape == pilotUnknown {
		return "", shape, errPilotAudit
	}
	if shape == pilotBaseline {
		return raw, shape, nil
	}
	rows := strings.Split(raw, "\n")
	kept := make([]string, 0, len(rows))
	removed := 0
	for _, row := range rows {
		s := strings.Join(strings.Fields(row), " ")
		if s == "" || s == "0: from all lookup local" || s == "32766: from all lookup main" {
			kept = append(kept, row)
		} else {
			removed++
		}
	}
	want := map[pilotShape]int{pilotBaseOnly: 1, pilotGuardPair: 2, pilotActive: 3}
	baseline := strings.Join(kept, "\n")
	if removed != want[shape] || !nativeBaseline(baseline) {
		return "", pilotUnknown, errPilotAudit
	}
	return baseline, shape, nil
}

// Deliberately no input of a journal baseline, token or expected phase.
// The policy digest is newly derived from the observed state. A present
// guard requires the complete retained pair or active lookup structure.
func derivePilotGuardPolicy(f pilotFirewallProjection, rpdb, boot, addresses string) (pilotGuardPolicyEvidence, error) {
	var out pilotGuardPolicyEvidence
	if f.fingerprint == ([32]byte{}) || f.nonFilter == ([32]byte{}) ||
		!validRead(NativeRead{true, boot}) || !validBootID(strings.TrimSpace(boot)) ||
		!validRead(NativeRead{true, addresses}) {
		return out, errPilotAudit
	}
	index, ok := nativeAddressIndex(addresses, "wgc1")
	if !ok {
		return out, errPilotAudit
	}
	filter, guard, e := projectPilotGuardFilter(f.filterRaw)
	if e != nil {
		return out, e
	}
	rules, shape, e := projectPilotGuardRPDB(rpdb)
	if e != nil || guard.state == pilotGuardChainExact && shape != pilotActive && shape != pilotGuardPair {
		return out, errPilotAudit
	}
	// Preserve raw boot and interface listing in the comparison rather
	// than substituting values carried in the persistent record.
	out = pilotGuardPolicyEvidence{
		baseline: pilotGuardDigest("nexus-pilot-projected-ipv6-policy-v1", boot, addresses,
			string(f.nonFilter[:]), filter, rules),
		current: pilotGuardDigest("nexus-pilot-current-ipv6-policy-v1", boot, addresses,
			string(f.fingerprint[:]), rpdb),
		boot: strings.TrimSpace(boot), index: index, rpdb: shape, guard: guard,
	}
	return out, nil
}

// Reuse the bounded read-only firewall collector. Two full observations
// must agree, including current state, not just projected baselines.
// This remains private and is not a native V3 reader/admission adapter.
func observePilotGuardPolicy(ctx context.Context, reader EnvironmentReader) (pilotGuardPolicyEvidence, error) {
	var zero pilotGuardPolicyEvidence
	if reader == nil || ctx.Err() != nil {
		return zero, errPilotAudit
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	read := func(name string, args ...string) (string, error) {
		if ctx.Err() != nil {
			return "", errPilotAudit
		}
		raw, e := reader.Run(ctx, name, args...)
		if e != nil || ctx.Err() != nil || !validRead(NativeRead{true, raw}) {
			return "", errPilotAudit
		}
		return raw, nil
	}
	capture := func() (pilotGuardPolicyEvidence, error) {
		boot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil { return zero, e }
		rules, e := read("ip", "-6", "rule", "show")
		if e != nil { return zero, e }
		addresses, e := read("ip", "-6", "addr", "show", "dev", "wgc1")
		if e != nil { return zero, e }
		f, e := capturePilotFirewall(ctx, reader)
		if e != nil { return zero, e }
		endRules, e := read("ip", "-6", "rule", "show")
		if e != nil || endRules != rules { return zero, errPilotAudit }
		endBoot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil || endBoot != boot { return zero, errPilotAudit }
		endAddresses, e := read("ip", "-6", "addr", "show", "dev", "wgc1")
		if e != nil || endAddresses != addresses { return zero, errPilotAudit }
		return derivePilotGuardPolicy(f, rules, boot, addresses)
	}
	a, e := capture()
	if e != nil { return zero, e }
	b, e := capture()
	if e != nil || a != b || ctx.Err() != nil {
		return zero, errPilotAudit
	}
	return a, nil
}
