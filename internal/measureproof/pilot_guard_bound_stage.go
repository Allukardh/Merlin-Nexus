package measureproof

import (
	"context"
	"time"
)

type boundGuardStageJournal interface {
	load() (*pilotRecord, error)
	loadBoundGuard() (*boundGuardJournalRecord, error)
	replaceBoundGuard(*boundGuardJournalRecord, boundGuardJournalRecord) error
}

type boundGuardStagingPort interface {
	EnvironmentReader
	// Independent runtime/lock/marker/socket reservation proof remains a
	// trusted port obligation; stable configuration does not prove it.
	verifyGuardStageScope(context.Context, pilotEgressScope) error
	changeGuardStage(context.Context, pilotGuardStagePlan, pilotGuardStage) error
}

// Private offline coordinator. No native implementation of the port.
// Consumes the same latch as V3 before any proof, cannot resume or retry.
// Every observation reads the invariant configuration from actual inputs,
// including while the exact live plan is only partially installed.
func stageBoundPilotGuard(ctx context.Context, p pilotGuardStagePlan, before pilotGuardBaselinePair, j boundGuardStageJournal, port boundGuardStagingPort, clock func() time.Time) error {
	if !p.valid() || !p.attempt.CompareAndSwap(false, true) {
		return errRuleOwnership
	}
	if ctx.Err() != nil || j == nil || port == nil || clock == nil {
		return errRuleOwnership
	}
	sameRecord := func(record *boundGuardJournalRecord) bool {
		if record == nil {
			want := pilotRecord{p.intent.scope.boot, p.intent.scope.baseline, pilotLookupOwned}
			got, e := j.load()
			return e == nil && got != nil && *got == want
		}
		got, e := j.loadBoundGuard()
		return e == nil && got != nil && *got == *record
	}
	observe := func(want pilotGuardStage, record *boundGuardJournalRecord) (pilotGuardInvariant, error) {
		var zero pilotGuardInvariant
		current := pilotStageWindow(ctx, clock)
		if !current() || !sameRecord(record) || !current() ||
			port.verifyGuardStageScope(ctx, p.intent.scope) != nil || !current() {
			return zero, errRuleOwnership
		}
		pair, e := collectPilotGuardBaselineWithPlan(ctx, port, clock, false, &p)
		v := pair.invariant
		if e != nil || !current() || v.stage != want || v.rpdb != pilotActive ||
			v.baseline != before.invariant.baseline || v.boot != p.intent.scope.boot ||
			v.index != p.intent.scope.index || v.source != p.intent.scope.local.Addr() ||
			!sameRecord(record) || !current() {
			return zero, errRuleOwnership
		}
		return v, nil
	}
	active, e := observe(pilotStageAbsent, nil)
	if e != nil {
		return errRuleOwnership
	}
	cur, e := bindGuardJournalEvidence(p, before, active, clock())
	if e != nil || ctx.Err() != nil || j.replaceBoundGuard(nil, cur) != nil {
		return errRuleOwnership
	}
	for prev := pilotStageAbsent; prev < pilotStageAttached; prev++ {
		next := prev + 1
		if !pilotGuardStageAdjacent(prev, next) {
			return errRuleOwnership
		}
		if _, e := observe(prev, &cur); e != nil {
			return errRuleOwnership
		}
		if ctx.Err() != nil || port.changeGuardStage(ctx, p, next) != nil {
			return errRuleOwnership
		}
		if _, e := observe(next, &cur); e != nil {
			return errRuleOwnership
		}
	}
	if _, e := observe(pilotStageAttached, &cur); e != nil {
		return errRuleOwnership
	}
	next := cur
	next.guard.phase = guardOwned
	if ctx.Err() != nil || j.replaceBoundGuard(&cur, next) != nil {
		return errRuleOwnership
	}
	if _, e := observe(pilotStageAttached, &next); e != nil {
		return errRuleOwnership
	}
	return nil
}
