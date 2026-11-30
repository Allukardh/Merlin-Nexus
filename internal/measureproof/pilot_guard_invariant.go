package measureproof

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"strings"
	"time"
)

// The invariant environment captures the configuration subset that can
// be re-observed under recognized overlays. It is NOT pilotAudit.digest:
// marked route-get responses intentionally change after staging. The
// historical route outcomes must not be reconstructed from expectations.
type pilotGuardInvariant struct {
	baseline, current [32]byte
	boot string
	index uint32
	source netip.Addr
	rpdb pilotShape
	stage pilotGuardStage
	guard pilotGuardChainEvidence
	at time.Time
}

// No expected record or hash enters this collector. Reuses the existing
// exact environment producer and its single-peer validation, preserving
// observed public identities, endpoints and route/firewall bytes. Only
// the exact full guard overlay and recognized RPDB rows are projected.
// No partial chain, socket operation, or route-get is permitted here.
func observePilotGuardInvariant(ctx context.Context, reader EnvironmentReader, clock func() time.Time) (pilotGuardInvariant, error) {
	pair, e := collectPilotGuardBaseline(ctx, reader, clock, false)
	return pair.invariant, e
}

// Both identities are calculated from the same independently read baseline
// inputs. They have different meanings and must not be substituted for each
// other. The historical route outcomes are only read in pre-overlay mode.
type pilotGuardBaselinePair struct {
	audit pilotAudit
	invariant pilotGuardInvariant
}

func observePilotGuardBaselinePair(ctx context.Context, reader EnvironmentReader, clock func() time.Time) (pilotGuardBaselinePair, error) {
	return collectPilotGuardBaseline(ctx, reader, clock, true)
}

func collectPilotGuardBaseline(ctx context.Context, reader EnvironmentReader, clock func() time.Time, withAudit bool) (pilotGuardBaselinePair, error) {
	return collectPilotGuardBaselineWithPlan(ctx, reader, clock, withAudit, nil)
}

// Only the live staging coordinator can request intermediate projection.
// Persistent inspection always uses the ordinary plan-free collector.
func collectPilotGuardBaselineWithPlan(ctx context.Context, reader EnvironmentReader, clock func() time.Time, withAudit bool, plan *pilotGuardStagePlan) (pilotGuardBaselinePair, error) {
	var zero pilotGuardBaselinePair
	if plan != nil && (withAudit || !plan.valid()) {
		return zero, errPilotAudit
	}
	if reader == nil || clock == nil || ctx.Err() != nil {
		return zero, errPilotAudit
	}
	ctx, cancel := context.WithTimeout(ctx, MaxCaptureSpan)
	defer cancel()
	start := clock()
	c := containmentCells(containmentPilot)[0]
	read := func(name string, args ...string) (string, error) {
		if ctx.Err() != nil {
			return "", errPilotAudit
		}
		s, e := reader.Run(ctx, name, args...)
		if e != nil || ctx.Err() != nil || !validRead(NativeRead{true, s}) {
			return "", errPilotAudit
		}
		return s, nil
	}
	capture := func() (pilotGuardBaselinePair, error) {
		tables, e := read("cat", "/proc/net/ip6_tables_names")
		security, ok := pilotTablesLoaded(tables)
		if e != nil || !ok {
			return zero, errPilotAudit
		}
		tables4, e := read("cat", "/proc/net/ip_tables_names")
		if _, ok := pilotTablesLoaded(tables4); e != nil || !ok {
			return zero, errPilotAudit
		}
		var out pilotGuardInvariant
		var rawRules, rawFilter string
		project := func(rules, filter, boot, addresses string, index uint32) (string, string, error) {
			// All these values originate in the same validated producer
			// read, not from the persistent record or expected scope.
			source, ok := pilotInvariantSource(addresses, index)
			if !ok || !validBootID(strings.TrimSpace(boot)) {
				return "", "", errPilotAudit
			}
			out.boot, out.index, out.source = strings.TrimSpace(boot), index, source
			baseRules, shape, e := projectPilotGuardRPDB(rules)
			if e != nil {
				return "", "", e
			}
			var baseFilter string
			var guard pilotGuardChainEvidence
			if plan == nil {
				baseFilter, guard, e = projectPilotGuardFilter(filter)
				if e != nil || guard.state == pilotGuardChainExact &&
					shape != pilotActive && shape != pilotGuardPair {
					return "", "", errPilotAudit
				}
			} else {
				if shape != pilotActive {
					return "", "", errPilotAudit
				}
				out.stage, e = observePilotGuardStage(*plan, filter)
				if e != nil {
					return "", "", errPilotAudit
				}
				guard, e = projectPilotGuardChain(filter)
				if e != nil {
					return "", "", errPilotAudit
				}
				// The exact plan has already established the complete
				// intermediate shape and matching original filter.
				// Remove only those validated rows from the digest input.
				rows := strings.Split(filter, "\n")
				kept := make([]string, 0, len(rows))
				for _, row := range rows {
					if !strings.Contains(row, pilotGuardChainPrefix) {
						kept = append(kept, row)
					}
				}
				baseFilter = strings.Join(kept, "\n")
			}
			if withAudit && (shape != pilotBaseline || guard.state != pilotGuardChainAbsent) {
				return "", "", errPilotAudit
			}
			rawRules, rawFilter = rules, filter
			out.rpdb, out.guard = shape, guard
			return baseRules, baseFilter, nil
		}
		env, e := readEnvironmentWithProjection(ctx, reader, c.iface, c.target, clock, project)
		if e != nil || !env.valid || rawRules == "" || rawFilter == "" {
			return zero, errPilotAudit
		}
		local, e := read("ip", "-6", "route", "show", "table", "local")
		if e != nil || TargetTable(local, true, c.iface, c.target.Addr()).Status != TableNoMatch {
			return zero, errPilotAudit
		}
		h := sha256.New()
		framed(h, "nexus-pilot-invariant-environment-v1")
		framed(h, string(env.digest[:]))
		framed(h, local)
		framed(h, tables)
		framed(h, tables4)
		// Historical digest serialization is unchanged. Share inputs rather
		// than try to reconstruct historical lookups from projected policy.
		historical := sha256.New()
		if withAudit {
			framed(historical, "nexus-r4-pilot-baseline-v2")
			framed(historical, string(env.digest[:]))
			framed(historical, local)
			framed(historical, tables)
			framed(historical, tables4)
		}
		additional := []string{"nat"}
		if security {
			additional = append(additional, "security")
		}
		for _, table := range additional {
			s, e := read("ip6tables", "-t", table, "-S")
			if e != nil {
				return zero, errPilotAudit
			}
			if _, _, e := projectPilotFirewallTable(table, s); e != nil {
				return zero, errPilotAudit
			}
			framed(h, table)
			framed(h, s)
			if withAudit {
				framed(historical, s)
			}
		}
		if withAudit {
			var wan netip.Addr
			for i, mark := range []string{"0", "0x40000000", "0x40000001"} {
				s, e := read("ip", "-6", "route", "get", c.target.Addr().String(), "mark", mark)
				if e != nil {
					return zero, errPilotAudit
				}
				m := []uint32{0, c.mark, c.mark | 1}[i]
				src, ok := cycleRouteSource(s, c.target.Addr(), "ppp0", m)
				if !ok || i != 0 && src != wan {
					return zero, errPilotAudit
				}
				wan = src
				framed(historical, s)
			}
		}
		finalRules, e := read("ip", "-6", "rule", "show")
		if e != nil || finalRules != rawRules {
			return zero, errPilotAudit
		}
		finalFilter, e := read("ip6tables", "-t", "filter", "-S")
		if e != nil || finalFilter != rawFilter {
			return zero, errPilotAudit
		}
		finalTables, e := read("cat", "/proc/net/ip6_tables_names")
		if e != nil || finalTables != tables {
			return zero, errPilotAudit
		}
		finalTables4, e := read("cat", "/proc/net/ip_tables_names")
		if e != nil || finalTables4 != tables4 || ctx.Err() != nil {
			return zero, errPilotAudit
		}
		copy(out.baseline[:], h.Sum(nil))
		out.current = pilotGuardDigest("nexus-pilot-current-invariant-environment-v1",
			string(out.baseline[:]), rawRules, rawFilter)
		pair := pilotGuardBaselinePair{invariant: out}
		if withAudit {
			framed(historical, finalRules)
			copy(pair.audit.digest[:], historical.Sum(nil))
		}
		return pair, nil
	}
	a, e := capture()
	if e != nil {
		return zero, e
	}
	b, e := capture()
	end := clock()
	if e != nil || a != b || start.IsZero() || !end.After(start) ||
		end.Sub(start) > MaxCaptureSpan || ctx.Err() != nil {
		return zero, errPilotAudit
	}
	a.invariant.at = end
	if withAudit {
		a.audit.at = end
	}
	return a, nil
}

// Intentionally unexported. Neither the existing baseline digest nor
// V3 journal fields are replaced by this new evidence domain.
func samePilotGuardInvariant(a, b pilotGuardInvariant) bool {
	return a.baseline != ([32]byte{}) && a.baseline == b.baseline &&
		a.current != ([32]byte{}) && b.current != ([32]byte{}) &&
		!a.at.IsZero() && !b.at.Before(a.at)
}

// Extract the unique observed global source only after the existing strict
// interface parser verifies identity and address flags. No extra read.
func pilotInvariantSource(raw string, index uint32) (netip.Addr, bool) {
	got, ok := nativeAddressIndex(raw, "wgc1")
	if !ok || got != index {
		return netip.Addr{}, false
	}
	for _, row := range nativeRows(raw)[1:] {
		f := strings.Fields(row)
		if len(f) >= 4 && f[0] == "inet6" && f[2] == "scope" && f[3] == "global" {
			p, e := netip.ParsePrefix(f[1])
			if e == nil && publicTarget(p.Addr()) {
				return p.Addr(), true
			}
		}
	}
	return netip.Addr{}, false
}
