package measureproof

import (
	"context"
	"strings"
)

// Raw observations supplied by a future trusted port. No expected policy
// digest or stage is passed to this read. The firewall collector must have
// verified inventory and complete listings; it is not an admission proof.
type pilotGuardStageSnapshot struct {
	firewall pilotFirewallProjection
	rules, boot, addresses string
}

// The ordinary projection intentionally rejects partial states. Here the
// live, process-local plan is required to independently check every exact
// intermediate row before removing it in memory. Retain current fingerprint
// of the actual listing; never substitute the projected digest for it.
func derivePilotGuardStagePolicy(p pilotGuardStagePlan, s pilotGuardStageSnapshot) (pilotGuardStage, pilotGuardPolicyEvidence, error) {
	var zero pilotGuardPolicyEvidence
	state, e := observePilotGuardStage(p, s.firewall.filterRaw)
	if e != nil {
		return pilotStageInvalid, zero, e
	}
	f := s.firewall
	if state != pilotStageAbsent {
		rows := strings.Split(f.filterRaw, "\n")
		kept := make([]string, 0, len(rows))
		for _, row := range rows {
			if !strings.Contains(row, pilotGuardChainPrefix) {
				kept = append(kept, row)
			}
		}
		f.filterRaw = strings.Join(kept, "\n")
	}
	v, e := derivePilotGuardPolicy(f, s.rules, s.boot, s.addresses)
	if e != nil || v.rpdb != pilotActive || v.boot != p.intent.scope.boot ||
		v.index != p.intent.scope.index {
		return pilotStageInvalid, zero, errRuleOwnership
	}
	return state, v, nil
}

type pilotGuardStageJournal interface {
	loadGuard() (*guardJournalRecord, error)
	replaceGuard(*guardJournalRecord, guardJournalRecord) error
}

type pilotGuardStagingPort interface {
	// Trusted independent full environment/lock/marker/socket reservation
	// proof. A projected IPv6 policy is not this proof. No native adapter
	// implements this contract today.
	verifyGuardStageScope(context.Context, pilotEgressScope) error
	readGuardStage(context.Context) (pilotGuardStageSnapshot, error)
	// Exactly one adjacent operation in a future same-process experiment.
	// No rollback or deletion operation. Error means completion uncertain.
	changeGuardStage(context.Context, pilotGuardStagePlan, pilotGuardStage) error
}

// Private offline coordinator, no native caller. expectedPolicy must be
// obtained independently before the experimental overlay; it is a separate
// digest from the legacy audit in p.intent.scope.baseline. The port must
// maintain the exclusive control lock/marker and actual full scope proof.
// A successful result records structural ownership only, never admission,
// wire egress or recovery authority. Never retry after any error.
func stagePilotGuard(ctx context.Context, p pilotGuardStagePlan, expectedPolicy [32]byte, j pilotGuardStageJournal, port pilotGuardStagingPort) error {
	if ctx.Err() != nil || j == nil || port == nil || !p.valid() ||
		expectedPolicy == ([32]byte{}) {
		return errRuleOwnership
	}
	observe := func(want pilotGuardStage, record *guardJournalRecord) bool {
		if ctx.Err() != nil {
			return false
		}
		if record != nil {
			got, e := j.loadGuard()
			if e != nil || got == nil || *got != *record {
				return false
			}
		}
		if port.verifyGuardStageScope(ctx, p.intent.scope) != nil || ctx.Err() != nil {
			return false
		}
		s, e := port.readGuardStage(ctx)
		if e != nil || ctx.Err() != nil {
			return false
		}
		state, evidence, e := derivePilotGuardStagePolicy(p, s)
		return e == nil && state == want && evidence.baseline == expectedPolicy && ctx.Err() == nil
	}
	// The concrete V3 journal only replaces the exact legacy lookup-owned
	// record; a previously persisted V3 intent cannot start again.
	if !observe(pilotStageAbsent, nil) || j.replaceGuard(nil, p.intent) != nil {
		return errRuleOwnership
	}
	cur := p.intent
	for before := pilotStageAbsent; before < pilotStageAttached; before++ {
		after := before + 1
		if !pilotGuardStageAdjacent(before, after) || !observe(before, &cur) ||
			port.changeGuardStage(ctx, p, after) != nil || !observe(after, &cur) {
			return errRuleOwnership
		}
	}
	// Re-observe before recording ownership and after durable receipt.
	// A failed write or uncertain final read never permits a continuation.
	if !observe(pilotStageAttached, &cur) {
		return errRuleOwnership
	}
	next := cur
	next.phase = guardOwned
	if j.replaceGuard(&cur, next) != nil || !observe(pilotStageAttached, &next) {
		return errRuleOwnership
	}
	return nil
}
