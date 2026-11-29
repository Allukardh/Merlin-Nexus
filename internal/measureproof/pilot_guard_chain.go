package measureproof

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// Candidate representation only, not a native rule writer. The chain name
// carries a per-attempt nonce instead of requiring an unobserved comment
// extension. A future allocator must use crypto/rand and prove absence.
const pilotGuardChainPrefix = "NXG_"

type pilotGuardChainState uint8

const (
	pilotGuardChainInvalid pilotGuardChainState = iota
	pilotGuardChainAbsent
	pilotGuardChainPartial
	pilotGuardChainExact
	pilotGuardChainConflict
)

type pilotGuardChainEvidence struct {
	state pilotGuardChainState
	hook, rule, token [32]byte
	filter [32]byte
	position uint32
	local, target netip.AddrPort
}

func pilotGuardChainName(nonce [12]byte) (string, bool) {
	if nonce == ([12]byte{}) {
		return "", false
	}
	return pilotGuardChainPrefix + hex.EncodeToString(nonce[:]), true
}

func validPilotGuardChainName(name string) bool {
	if !strings.HasPrefix(name, pilotGuardChainPrefix) {
		return false
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(name, pilotGuardChainPrefix))
	if err != nil || len(raw) != 12 {
		return false
	}
	var nonce [12]byte
	copy(nonce[:], raw)
	canonical, ok := pilotGuardChainName(nonce)
	return ok && canonical == name
}

func pilotGuardDigest(domain string, fields ...string) (out [32]byte) {
	h := sha256.New()
	framed(h, domain)
	for _, field := range fields {
		framed(h, field)
	}
	copy(out[:], h.Sum(nil))
	return out
}

// Closed grammar for the two DNS rows actually observed on the pilot
// firmware. This is deliberately not a general firewall equivalence test.
// No address or user-specific terminal data is embedded.
func pilotDNSOutputRows() []string {
	return []string{
		`-A OUTPUT -p udp -m udp --dport 53 -m u32 --u32 "0x30>>0xf&0x1=0x0" -j OUTPUT_DNS`,
		`-A OUTPUT -p tcp -m tcp --dport 53 -m u32 --u32 "0x34>>0x1a&0x3c@0x8>>0xf&0x1=0x0" -j OUTPUT_DNS`,
	}
}

// Decode the proposed exact listing grammar, not arbitrary xtables
// options. Readback spelling must later be verified on the actual firmware.
// No commands are executed or returned by this parser.
func parsePilotGuardJump(line, chain string) (local, target netip.AddrPort, ok bool) {
	f := strings.Fields(line)
	if len(f) != 19 || strings.Join(f, " ") != line || !validPilotGuardChainName(chain) ||
		f[0] != "-A" || f[1] != "OUTPUT" || f[2] != "-s" || f[4] != "-d" ||
		!slices.Equal(f[6:14], []string{"!", "-o", "wgc1", "-p", "tcp", "-m", "tcp", "--sport"}) ||
		f[15] != "--dport" || f[17] != "-j" || f[18] != chain {
		return local, target, false
	}
	address := func(s string) (netip.Addr, bool) {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Bits() != 128 || p.String() != s || !publicTarget(p.Addr()) {
			return netip.Addr{}, false
		}
		return p.Addr(), true
	}
	port := func(s string) (uint16, bool) {
		n, err := strconv.ParseUint(s, 10, 16)
		return uint16(n), err == nil && n != 0 && strconv.FormatUint(n, 10) == s
	}
	a, aok := address(f[3])
	b, bok := address(f[5])
	lp, lok := port(f[14])
	tp, tok := port(f[16])
	if !aok || !bok || !lok || !tok || a == b {
		return local, target, false
	}
	local, target = netip.AddrPortFrom(a, lp), netip.AddrPortFrom(b, tp)
	if target != containmentCells(containmentPilot)[0].target {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	return local, target, true
}

// Inspect the complete filter listing. Any additional OUTPUT row, reserved
// namespace use or unexpected reference blocks the candidate. Partial
// chain creation/population is never an owned or effective guard. This
// is structural evidence only; do not use it as a V3 baseline, native
// installation receipt, or authorization to connect/delete/replay.
func projectPilotGuardChain(raw string) (pilotGuardChainEvidence, error) {
	policy, output, err := projectPilotFirewallTable("filter", raw)
	if err != nil {
		return pilotGuardChainEvidence{}, err
	}
	out := pilotGuardChainEvidence{
		state: pilotGuardChainConflict,
		filter: pilotGuardDigest("nexus-pilot-guard-filter-v1", raw),
	}
	dns := pilotDNSOutputRows()
	if policy != "ACCEPT" {
		return out, nil
	}
	var chain, jump string
	var drop bool
	// Discover rather than receive an expected chain name or token.
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, pilotGuardChainPrefix) {
			continue
		}
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "-N" && validPilotGuardChainName(f[1]) && chain == "" &&
			line == "-N "+f[1] {
			chain = f[1]
		} else if len(f) == 2 && f[0] == "-N" {
			return out, nil
		}
	}
	for _, line := range strings.Split(raw, "\n") {
		if !strings.Contains(line, pilotGuardChainPrefix) {
			continue
		}
		if chain == "" {
			return out, nil
		}
		switch {
		case line == "-N "+chain:
		case line == "-A "+chain+" -j DROP" && !drop:
			drop = true
		case jump == "":
			local, target, ok := parsePilotGuardJump(line, chain)
			if !ok {
				return out, nil
			}
			jump = line
			out.local, out.target = local, target
		default:
			return out, nil
		}
	}
	if jump == "" {
		if !slices.Equal(output, dns) {
			return out, nil
		}
		if chain != "" {
			out.state = pilotGuardChainPartial
			return out, nil
		}
		out.state = pilotGuardChainAbsent
	} else {
		if !drop || len(output) != 3 || output[0] != jump || !slices.Equal(output[1:], dns) {
			return out, nil
		}
		out.state = pilotGuardChainExact
		out.rule = pilotGuardDigest("nexus-pilot-guard-chain-rule-v1", jump, "-A "+chain+" -j DROP")
		out.token = pilotGuardDigest("nexus-pilot-guard-chain-token-v1", chain)
	}
	out.hook = pilotGuardDigest("nexus-pilot-guard-output-hook-v1", "ip6tables", "filter", "OUTPUT", policy, dns[0], dns[1])
	out.position = 1
	return out, nil
}
