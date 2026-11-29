package measureproof

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// This is a passive baseline audit, not permission to reserve a mark,
// install a guard, open a socket or treat a measured path as healthy.
// Additional firewall tables are fingerprinted, NOT semantically approved.
// No raw addresses, keys or firewall rows leave this private collector.
type pilotAudit struct {
	digest [32]byte
	at     time.Time
}

var errPilotAudit = errors.New("pilot baseline evidence incomplete or changed")

// Do not deliberately query an unlisted table: legacy iptables may try
// to load a module when a table is unavailable. The list is an observation,
// not a race-free guarantee or proof that an absent table is unsupported.
// G5-P0 observed filter/mangle/raw/nat loaded for both families. Security
// is optional: observe its presence, never deliberately query it if absent.
func pilotTablesLoaded(raw string) (security, ok bool) {
	want := map[string]bool{"filter": true, "mangle": true, "raw": true, "nat": true}
	if !validRead(NativeRead{true, raw}) {
		return false, false
	}
	for _, row := range nativeRows(raw) {
		if row == "security" && !security {
			security = true
			continue
		}
		if !want[row] {
			return false, false
		}
		delete(want, row)
	}
	return security, len(want) == 0
}

func auditPilot(ctx context.Context, reader EnvironmentReader, clock func() time.Time) (pilotAudit, error) {
	if reader == nil || clock == nil || ctx.Err() != nil {
		return pilotAudit{}, errPilotAudit
	}
	ctx, cancel := context.WithTimeout(ctx, MaxCaptureSpan)
	defer cancel()
	c := containmentCells(containmentPilot)[0]
	start := clock()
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
	capture := func() ([32]byte, error) {
		var zero [32]byte
		fail := func(stage string) ([32]byte, error) { return zero, fmt.Errorf("%w: %s", errPilotAudit, stage) }
		tables, e := read("cat", "/proc/net/ip6_tables_names")
		security, ok := pilotTablesLoaded(tables)
		if e != nil || !ok {
			return fail("IPv6 firewall table inventory")
		}
		tables4, e := read("cat", "/proc/net/ip_tables_names")
		if _, ok := pilotTablesLoaded(tables4); e != nil || !ok {
			return fail("IPv4 firewall table inventory")
		}
		env, e := readEnvironment(ctx, reader, c.iface, c.target, clock)
		if e != nil {
			return fail("native environment")
		}
		local, e := read("ip", "-6", "route", "show", "table", "local")
		if e != nil || TargetTable(local, true, c.iface, c.target.Addr()).Status != TableNoMatch {
			return fail("local IPv6 table")
		}
		h := sha256.New()
		framed(h, "nexus-r4-pilot-baseline-v2")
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
				return fail("IPv6 firewall " + table)
			}
			framed(h, s)
		}
		var wan netip.Addr
		for i, mark := range []string{"0", "0x40000000", "0x40000001"} {
			s, e := read("ip", "-6", "route", "get", c.target.Addr().String(), "mark", mark)
			if e != nil {
				return fail("baseline route lookup " + mark)
			}
			m := []uint32{0, c.mark, c.mark | 1}[i]
			src, ok := cycleRouteSource(s, c.target.Addr(), "ppp0", m)
			if !ok || i != 0 && src != wan {
				return fail("baseline route identity " + mark)
			}
			wan = src
			framed(h, s)
		}
		rules, e := read("ip", "-6", "rule", "show")
		if e != nil || !nativeBaseline(rules) {
			return fail("IPv6 rule baseline")
		}
		finalTables, e := read("cat", "/proc/net/ip6_tables_names")
		if e != nil || strings.TrimSpace(finalTables) != strings.TrimSpace(tables) {
			return fail("IPv6 firewall table inventory changed")
		}
		finalTables4, e := read("cat", "/proc/net/ip_tables_names")
		if e != nil || strings.TrimSpace(finalTables4) != strings.TrimSpace(tables4) {
			return fail("IPv4 firewall table inventory changed")
		}
		framed(h, rules)
		copy(zero[:], h.Sum(nil))
		return zero, nil
	}
	a, e := capture()
	if e != nil {
		return pilotAudit{}, e
	}
	b, e := capture()
	end := clock()
	if e != nil {
		return pilotAudit{}, e
	}
	if a != b || start.IsZero() || !end.After(start) || end.Sub(start) > MaxCaptureSpan || ctx.Err() != nil {
		return pilotAudit{}, errPilotAudit
	}
	return pilotAudit{a, end}, nil
}

func auditNativePilot(ctx context.Context) (pilotAudit, error) {
	return auditPilot(ctx, systemio.R4PilotRunner{}, time.Now)
}
