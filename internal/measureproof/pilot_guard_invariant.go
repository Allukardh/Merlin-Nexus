package measureproof

import (
	"context"
	"crypto/sha256"
	"time"
)

// The invariant environment captures the configuration subset that can
// be re-observed under recognized overlays. It is NOT pilotAudit.digest:
// marked route-get responses intentionally change after staging. The
// historical route outcomes must not be reconstructed from expectations.
type pilotGuardInvariant struct {
	baseline, current [32]byte
	rpdb pilotShape
	guard pilotGuardChainEvidence
	at time.Time
}

// No expected record or hash enters this collector. Reuses the existing
// exact environment producer and its single-peer validation, preserving
// observed public identities, endpoints and route/firewall bytes. Only
// the exact full guard overlay and recognized RPDB rows are projected.
// No partial chain, socket operation, or route-get is permitted here.
func observePilotGuardInvariant(ctx context.Context, reader EnvironmentReader, clock func() time.Time) (pilotGuardInvariant, error) {
	var zero pilotGuardInvariant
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
	capture := func() (pilotGuardInvariant, error) {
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
		project := func(rules, filter string) (string, string, error) {
			baseRules, shape, e := projectPilotGuardRPDB(rules)
			if e != nil {
				return "", "", e
			}
			baseFilter, guard, e := projectPilotGuardFilter(filter)
			if e != nil || guard.state == pilotGuardChainExact &&
				shape != pilotActive && shape != pilotGuardPair {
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
		return out, nil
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
	a.at = end
	return a, nil
}

// Intentionally unexported. Neither the existing baseline digest nor
// V3 journal fields are replaced by this new evidence domain.
func samePilotGuardInvariant(a, b pilotGuardInvariant) bool {
	return a.baseline != ([32]byte{}) && a.baseline == b.baseline &&
		a.current != ([32]byte{}) && b.current != ([32]byte{}) &&
		!a.at.IsZero() && !b.at.Before(a.at)
}
