package measureproof

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// This private projection describes a native listing, not an effective
// firewall path or an owned rule. Preserve bytes and order; do not normalize
// opaque extension arguments or infer semantics from an empty OUTPUT chain.
type pilotFirewallProjection struct {
	fingerprint [32]byte
	outputPolicy string
	outputRows []string
	securityLoaded bool
	filterRaw string
	nonFilter [32]byte
}

func pilotBuiltinChains(table string) (required []string, optional string) {
	switch table {
	case "filter", "security":
		return []string{"INPUT", "FORWARD", "OUTPUT"}, ""
	case "raw":
		return []string{"PREROUTING", "OUTPUT"}, ""
	case "mangle":
		return []string{"PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"}, ""
	case "nat":
		return []string{"PREROUTING", "OUTPUT", "POSTROUTING"}, "INPUT"
	default:
		return nil, ""
	}
}

func pilotChainName(s string) bool {
	if len(s) == 0 || len(s) > 28 || s[0] == '-' {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || strings.ContainsRune("_.+-", c)) {
			return false
		}
	}
	return true
}

// Verify that a listing row cannot carry an unfinished quoted/escaped
// argument into the next row. This is only a framing check, not a shell
// parser and never an instruction to execute the listing.
func pilotListingLine(s string) bool {
	var quote rune
	escaped := false
	for _, c := range s {
		if c < 32 && c != '\t' || c == 127 {
			return false
		}
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
		}
	}
	return quote == 0 && !escaped
}

// -S of a complete table, not a per-chain listing. Require declarations for
// every row and all expected built-in hooks. Unknown argument grammar stays
// opaque; a later matcher must independently reject ambiguous semantics.
func projectPilotFirewallTable(table, raw string) (policy string, rows []string, err error) {
	fail := func() (string, []string, error) { return "", nil, errPilotAudit }
	required, optional := pilotBuiltinChains(table)
	if len(required) == 0 || !validRead(NativeRead{true, raw}) {
		return fail()
	}
	builtins := make(map[string]bool)
	for _, chain := range required {
		builtins[chain] = true
	}
	if optional != "" {
		builtins[optional] = true
	}
	declared := make(map[string]bool)
	policies := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			// Whitespace-only lines are not rule records.
			if !pilotListingLine(line) { return fail() }
			continue
		}
		if !pilotListingLine(line) {
			return fail()
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || !pilotChainName(fields[1]) {
			return fail()
		}
		chain := fields[1]
		switch fields[0] {
		case "-P":
			if len(fields) != 3 || !builtins[chain] || declared[chain] ||
				(fields[2] != "ACCEPT" && fields[2] != "DROP") {
				return fail()
			}
			declared[chain], policies[chain] = true, fields[2]
		case "-N":
			if len(fields) != 2 || builtins[chain] || declared[chain] {
				return fail()
			}
			declared[chain] = true
		case "-A":
			if len(fields) < 3 || !declared[chain] {
				return fail()
			}
			if chain == "OUTPUT" {
				rows = append(rows, line)
			}
		default:
			return fail()
		}
	}
	for _, chain := range required {
		if policies[chain] == "" {
			return fail()
		}
	}
	return policies["OUTPUT"], rows, nil
}

// The inventory is checked before and after the listing sequence. Only
// tables explicitly observed loaded are queried. This cannot eliminate
// external unload/rebuild races between commands.
func capturePilotFirewall(ctx context.Context, reader EnvironmentReader) (pilotFirewallProjection, error) {
	fail := func() (pilotFirewallProjection, error) { return pilotFirewallProjection{}, errPilotAudit }
	if reader == nil || ctx.Err() != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, maxNativeCapture)
	defer cancel()
	read := func(name string, args ...string) (string, error) {
		if ctx.Err() != nil { return "", errPilotAudit }
		raw, e := reader.Run(ctx, name, args...)
		if e != nil || ctx.Err() != nil || !validRead(NativeRead{true, raw}) {
			return "", errPilotAudit
		}
		return raw, nil
	}
	inventory, e := read("cat", "/proc/net/ip6_tables_names")
	security, ok := pilotTablesLoaded(inventory)
	if e != nil || !ok {
		return fail()
	}
	tables := []string{"filter", "mangle", "raw", "nat"}
	if security {
		tables = append(tables, "security")
	}
	h := sha256.New()
	framed(h, "nexus-pilot-ip6tables-listing-v1")
	framed(h, inventory)
	other := sha256.New()
	framed(other, "nexus-pilot-nonfilter-ip6tables-v1")
	framed(other, inventory)
	out := pilotFirewallProjection{securityLoaded: security}
	for _, table := range tables {
		raw, e := read("ip6tables", "-t", table, "-S")
		if e != nil { return fail() }
		policy, rows, e := projectPilotFirewallTable(table, raw)
		if e != nil { return fail() }
		framed(h, table)
		framed(h, raw)
		if table == "filter" {
			out.outputPolicy, out.outputRows = policy, rows
			out.filterRaw = raw
		} else {
			framed(other, table)
			framed(other, raw)
		}
	}
	final, e := read("cat", "/proc/net/ip6_tables_names")
	if e != nil || final != inventory || ctx.Err() != nil {
		return fail()
	}
	copy(out.fingerprint[:], h.Sum(nil))
	copy(out.nonFilter[:], other.Sum(nil))
	return out, nil
}

func observePilotFirewall(ctx context.Context, reader EnvironmentReader) (pilotFirewallProjection, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	a, e := capturePilotFirewall(ctx, reader)
	if e != nil { return pilotFirewallProjection{}, e }
	b, e := capturePilotFirewall(ctx, reader)
	if e != nil || a.fingerprint != b.fingerprint || ctx.Err() != nil {
		return pilotFirewallProjection{}, errPilotAudit
	}
	return a, nil
}

// Not wired to V3 classification or admission. A stable listing is
// not independent baseline reconstruction or proof of packet egress.
func observeNativePilotFirewall(ctx context.Context) (pilotFirewallProjection, error) {
	return observePilotFirewall(ctx, systemio.R4PilotRunner{})
}
