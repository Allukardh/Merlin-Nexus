package measureproof

import (
	"context"
	"errors"
	"strings"
	"time"
)

// PilotFirewallReport is a redacted structural diagnostic, not evidence
// of effective protection or an admission token.
type PilotFirewallReport struct {
	Scope string `json:"scope"`
	Listing string `json:"listing"`
	OutputPolicy string `json:"output_policy,omitempty"`
	OutputRules *int `json:"output_rules,omitempty"`
	SecurityTable string `json:"security_table,omitempty"`
	Matches string `json:"matches"`
	TCPMatch string `json:"tcp_match,omitempty"`
	CommentMatch string `json:"comment_match,omitempty"`
}

var errPilotFirewallDiagnostic = errors.New("passive pilot firewall observation incomplete or changed")

func newPilotFirewallReport() PilotFirewallReport {
	return PilotFirewallReport{
		Scope: "IPv6 firewall listing and registered matches; passive only",
		Listing: "not_run", Matches: "not_run",
	}
}

type pilotMatchInventory struct {
	tcp, comment bool
}

// Registered names alone do not establish userspace extension availability,
// revision support or ability to install a rule. Duplicate names may occur.
func parsePilotMatchInventory(raw string) (pilotMatchInventory, bool) {
	var out pilotMatchInventory
	if len(raw) > 2<<20 {
		return out, false
	}
	for _, line := range strings.Split(raw, "\n") {
		if line == "" {
			continue
		}
		if len(line) > 64 {
			return pilotMatchInventory{}, false
		}
		for _, c := range line {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '_' || c == '-') {
				return pilotMatchInventory{}, false
			}
		}
		out.tcp = out.tcp || line == "tcp"
		out.comment = out.comment || line == "comment"
	}
	return out, true
}

func pilotFirewallReport(ctx context.Context, reader EnvironmentReader) (PilotFirewallReport, error) {
	out := newPilotFirewallReport()
	if ctx.Err() != nil || reader == nil {
		return out, errPilotFirewallDiagnostic
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	readMatches := func() (string, pilotMatchInventory, bool) {
		if ctx.Err() != nil {
			return "", pilotMatchInventory{}, false
		}
		raw, e := reader.Run(ctx, "cat", "/proc/net/ip6_tables_matches")
		m, ok := parsePilotMatchInventory(raw)
		return raw, m, e == nil && ctx.Err() == nil && ok
	}
	first, m, ok := readMatches()
	p, e := observePilotFirewall(ctx, reader)
	if e == nil && p.fingerprint != ([32]byte{}) && ctx.Err() == nil {
		out.Listing = "stable"
		out.OutputPolicy = p.outputPolicy
		n := len(p.outputRows)
		out.OutputRules = &n
		out.SecurityTable = "not_listed"
		if p.securityLoaded {
			out.SecurityTable = "listed"
		}
	} else {
		out.Listing = "unverified"
	}
	second, _, finalOK := readMatches()
	out.Matches = "unverified"
	if ok && finalOK && first == second && ctx.Err() == nil {
		out.Matches = "stable"
		label := func(v bool) string {
			if v {
				return "registered"
			}
			return "not_listed"
		}
		out.TCPMatch, out.CommentMatch = label(m.tcp), label(m.comment)
	}
	if out.Listing != "stable" || out.Matches != "stable" || ctx.Err() != nil {
		return out, errPilotFirewallDiagnostic
	}
	// Missing registration is an observation, not a read failure.
	return out, nil
}
