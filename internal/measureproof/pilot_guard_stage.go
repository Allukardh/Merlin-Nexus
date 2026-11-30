package measureproof

import (
	"crypto/rand"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
)

// A stage plan is process-local expected listing data, not a mutation
// capability. The caller must obtain independent full baseline evidence,
// hold the control exclusion and durably write guardAdding before any
// future installation. A plan cannot resume an interrupted installation.
type pilotGuardStagePlan struct {
	intent guardJournalRecord
	filter [32]byte
	chain, jump string
	// Copies share the same process-local one-shot latch. This is not a
	// durable marker and cannot authorize a new attempt after restart.
	attempt *atomic.Bool
}

type pilotGuardStage uint8

const (
	pilotStageInvalid pilotGuardStage = iota
	pilotStageAbsent
	pilotStageCreated
	pilotStagePopulated
	pilotStageAttached
)

func pilotStageJump(scope pilotEgressScope, chain string) string {
	return fmt.Sprintf("-A OUTPUT -s %s -d %s ! -o wgc1 -p tcp -m tcp --sport %d --dport %d -j %s",
		netip.PrefixFrom(scope.local.Addr(), 128), netip.PrefixFrom(scope.target.Addr(), 128),
		scope.local.Port(), scope.target.Port(), chain)
}

func (p pilotGuardStagePlan) valid() bool {
	if p.attempt == nil || !p.intent.valid() || p.intent.phase != guardAdding || p.intent.position != 1 ||
		p.filter == ([32]byte{}) || !validPilotGuardChainName(p.chain) ||
		p.jump != pilotStageJump(p.intent.scope, p.chain) {
		return false
	}
	local, target, ok := parsePilotGuardJump(p.jump, p.chain)
	dns := pilotDNSOutputRows()
	return ok && local == p.intent.scope.local && target == p.intent.scope.target &&
		p.intent.hook == pilotGuardDigest("nexus-pilot-guard-output-hook-v1", "ip6tables", "filter", "OUTPUT", "ACCEPT", dns[0], dns[1]) &&
		p.intent.rule == pilotGuardDigest("nexus-pilot-guard-chain-rule-v1", p.jump, "-A "+p.chain+" -j DROP") &&
		p.intent.token == pilotGuardDigest("nexus-pilot-guard-chain-token-v1", p.chain)
}

// Generate the intent from an independently observed absent filter and a
// prepared scope. This binds the filter component only, never asserts the
// supplied historical baseline has been independently verified.
func preparePilotGuardStage(scope pilotEgressScope, raw string) (pilotGuardStagePlan, error) {
	return preparePilotGuardStageWith(scope, raw, rand.Reader)
}

func preparePilotGuardStageWith(scope pilotEgressScope, raw string, entropy io.Reader) (pilotGuardStagePlan, error) {
	var zero pilotGuardStagePlan
	g, e := projectPilotGuardChain(raw)
	if e != nil || g.state != pilotGuardChainAbsent || entropy == nil {
		return zero, errRuleOwnership
	}
	var nonce [12]byte
	if _, e := io.ReadFull(entropy, nonce[:]); e != nil {
		return zero, errRuleOwnership
	}
	chain, ok := pilotGuardChainName(nonce)
	if !ok {
		return zero, errRuleOwnership
	}
	jump := pilotStageJump(scope, chain)
	p := pilotGuardStagePlan{
		intent: guardJournalRecord{
			scope: scope, hook: g.hook, position: g.position, phase: guardAdding,
			rule: pilotGuardDigest("nexus-pilot-guard-chain-rule-v1", jump, "-A "+chain+" -j DROP"),
			token: pilotGuardDigest("nexus-pilot-guard-chain-token-v1", chain),
		},
		filter: g.filter, chain: chain, jump: jump, attempt: &atomic.Bool{},
	}
	if !p.valid() {
		return zero, errRuleOwnership
	}
	return p, nil
}

// Classify a fresh complete listing relative to the prepared plan. The
// strict general projection rejects ambiguity, but partial states need
// extra exact identity checks here. Never treat a partial state as absent.
// Only remove the three known rows for comparison, never from the kernel.
func observePilotGuardStage(p pilotGuardStagePlan, raw string) (pilotGuardStage, error) {
	if !p.valid() {
		return pilotStageInvalid, errRuleOwnership
	}
	g, e := projectPilotGuardChain(raw)
	if e != nil || g.state == pilotGuardChainInvalid || g.state == pilotGuardChainConflict {
		return pilotStageInvalid, errRuleOwnership
	}
	declared, populated, attached := false, false, false
	lines := strings.Split(raw, "\n")
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		if !strings.Contains(line, pilotGuardChainPrefix) {
			kept = append(kept, line)
			continue
		}
		switch {
		case line == "-N "+p.chain && !declared:
			declared = true
		case line == "-A "+p.chain+" -j DROP" && !populated:
			populated = true
		case line == p.jump && !attached:
			attached = true
		default:
			return pilotStageInvalid, errRuleOwnership
		}
	}
	base, e := projectPilotGuardChain(strings.Join(kept, "\n"))
	if e != nil || base.state != pilotGuardChainAbsent || base.filter != p.filter ||
		base.hook != p.intent.hook || base.position != p.intent.position {
		return pilotStageInvalid, errRuleOwnership
	}
	switch {
	case !declared && !populated && !attached && g.state == pilotGuardChainAbsent:
		return pilotStageAbsent, nil
	case declared && !populated && !attached && g.state == pilotGuardChainPartial:
		return pilotStageCreated, nil
	case declared && populated && !attached && g.state == pilotGuardChainPartial:
		return pilotStagePopulated, nil
	case declared && populated && attached && g.state == pilotGuardChainExact &&
		g.hook == p.intent.hook && g.position == p.intent.position &&
		g.local == p.intent.scope.local && g.target == p.intent.scope.target &&
		g.rule == p.intent.rule && g.token == p.intent.token:
		return pilotStageAttached, nil
	default:
		return pilotStageInvalid, errRuleOwnership
	}
}

// Adjacent states only, for a future same-process coordinator. A shape
// transition is not a successful mutation receipt or permission to replay.
func pilotGuardStageAdjacent(before, after pilotGuardStage) bool {
	return before >= pilotStageAbsent && before < pilotStageAttached && after == before+1
}
