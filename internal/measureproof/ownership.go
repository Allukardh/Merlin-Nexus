package measureproof

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// Private write-ahead contract for exactly one marked diagnostic cell.
// No native rule writer or persistent store is connected by this file.
type rulePhase uint8

const (
	ruleBegin rulePhase = iota + 1
	ruleGuardStarted
	ruleGuardOwned
	ruleLookupStarted
	ruleLookupOwned
	ruleLookupDeleting
	ruleGuardDeleting
	ruleRestored
)

type ruleRecord struct {
	boot  string
	cell  cycleCell
	phase rulePhase
}

func (r ruleRecord) valid() bool {
	if !validBootID(r.boot) || r.cell.mark != 0x40000000 || r.phase < ruleBegin || r.phase > ruleRestored {
		return false
	}
	for _, endpoint := range []string{"cloudflare", "google"} {
		if c, ok := makeCycleCell(r.cell.iface, endpoint); ok && c == r.cell {
			return true
		}
	}
	return false
}

// All calls must be made under one shared control lock. A store must persist
// exact records atomically before returning success, and compare the previous
// record (including nil) rather than overwrite unexpected/corrupt evidence.
// No matching rule alone establishes ownership.
type ruleJournal interface {
	load() (*ruleRecord, error)
	replace(previous *ruleRecord, next *ruleRecord) error
}
type rulePort interface {
	EnvironmentReader
	// A concrete adapter must verify the actual prohibit error for this cell,
	// not merely a nonzero exit status. No active probe is needed.
	proveBlocked(context.Context, cycleCell) error
	// Only exact cell selectors with full mark mask are allowed. The port must
	// refuse other operations and return error on uncertain command completion.
	change(context.Context, cycleCell, ruleOperation) error
}
type ruleOperation uint8

const (
	addGuard ruleOperation = iota + 1
	addLookup
	deleteLookup
	deleteGuard
)

type ruleShape uint8

const (
	shapeUnknown ruleShape = iota
	shapeBaseline
	shapeGuard
	shapeBoth
)

var errRuleOwnership = errors.New("diagnostic rule ownership uncertain; retain journal and stop")

func ruleShapeOf(raw string, c cycleCell) ruleShape {
	if !validRead(NativeRead{true, raw}) {
		return shapeUnknown
	}
	if nativeBaseline(raw) {
		return shapeBaseline
	}
	if cyclePolicyOK(raw, c) {
		return shapeBoth
	}
	guard := "10001: from all to " + c.target.Addr().String() + " fwmark 0x40000000 iif lo prohibit"
	if slices.Equal(nativeRows(raw), []string{"0: from all lookup local", guard, "32766: from all lookup main"}) {
		return shapeGuard
	}
	return shapeUnknown
}
func observeRules(ctx context.Context, p rulePort, r ruleRecord) ruleShape {
	if !r.valid() || ctx.Err() != nil {
		return shapeUnknown
	}
	boot, e := p.Run(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	if e != nil || !validRead(NativeRead{true, boot}) || strings.TrimSpace(boot) != r.boot {
		return shapeUnknown
	}
	raw, e := p.Run(ctx, "ip", "-6", "rule", "show")
	if e != nil || ctx.Err() != nil {
		return shapeUnknown
	}
	return ruleShapeOf(raw, r.cell)
}
func advanceRule(j ruleJournal, r *ruleRecord, phase rulePhase) error {
	next := *r
	next.phase = phase
	if !next.valid() || j.replace(r, &next) != nil {
		return errRuleOwnership
	}
	*r = next
	return nil
}

// Stage never resumes a previous transaction. Any pending journal must first
// be handled by explicit recovery. Failed adds leave the started receipt.
func stageRules(ctx context.Context, p rulePort, j ruleJournal, r ruleRecord) error {
	if p == nil || j == nil || !r.valid() || r.phase != ruleBegin {
		return errRuleOwnership
	}
	old, e := j.load()
	if e != nil || old != nil || observeRules(ctx, p, r) != shapeBaseline {
		return errRuleOwnership
	}
	if j.replace(nil, &r) != nil {
		return errRuleOwnership
	}
	if advanceRule(j, &r, ruleGuardStarted) != nil || observeRules(ctx, p, r) != shapeBaseline {
		return errRuleOwnership
	}
	if p.change(ctx, r.cell, addGuard) != nil || observeRules(ctx, p, r) != shapeGuard {
		return errRuleOwnership
	}
	if advanceRule(j, &r, ruleGuardOwned) != nil {
		return errRuleOwnership
	}
	if p.proveBlocked(ctx, r.cell) != nil || observeRules(ctx, p, r) != shapeGuard {
		return errRuleOwnership
	}
	if advanceRule(j, &r, ruleLookupStarted) != nil || observeRules(ctx, p, r) != shapeGuard {
		return errRuleOwnership
	}
	if p.change(ctx, r.cell, addLookup) != nil || observeRules(ctx, p, r) != shapeBoth {
		return errRuleOwnership
	}
	return advanceRule(j, &r, ruleLookupOwned)
}

// Recovery is forward cleanup only. An interrupted add with a matching rule
// present is ambiguous, even if its shape is exactly right. An interrupted
// delete of a previously owned rule can resume on either exact side. A lost
// confirmed rule outside a recorded delete is not silently accepted.
func restoreRules(ctx context.Context, p rulePort, j ruleJournal, boot string, c cycleCell) error {
	if p == nil || j == nil || ctx.Err() != nil {
		return errRuleOwnership
	}
	old, e := j.load()
	if e != nil {
		return errRuleOwnership
	}
	if old == nil {
		if observeRules(ctx, p, ruleRecord{boot, c, ruleBegin}) == shapeBaseline {
			return nil
		}
		return errRuleOwnership
	}
	r := *old
	if !r.valid() || r.boot != boot || r.cell != c {
		return errRuleOwnership
	}
	for {
		shape := observeRules(ctx, p, r)
		switch r.phase {
		case ruleBegin, ruleGuardStarted:
			if shape != shapeBaseline || advanceRule(j, &r, ruleRestored) != nil {
				return errRuleOwnership
			}
		case ruleGuardOwned, ruleLookupStarted:
			if shape != shapeGuard || advanceRule(j, &r, ruleGuardDeleting) != nil {
				return errRuleOwnership
			}
		case ruleLookupOwned:
			if shape != shapeBoth || advanceRule(j, &r, ruleLookupDeleting) != nil {
				return errRuleOwnership
			}
		case ruleLookupDeleting:
			if shape == shapeBoth {
				if p.change(ctx, c, deleteLookup) != nil || observeRules(ctx, p, r) != shapeGuard {
					return errRuleOwnership
				}
			} else if shape != shapeGuard {
				return errRuleOwnership
			}
			if advanceRule(j, &r, ruleGuardDeleting) != nil {
				return errRuleOwnership
			}
		case ruleGuardDeleting:
			if shape == shapeGuard {
				if p.proveBlocked(ctx, c) != nil || observeRules(ctx, p, r) != shapeGuard || p.change(ctx, c, deleteGuard) != nil || observeRules(ctx, p, r) != shapeBaseline {
					return errRuleOwnership
				}
			} else if shape != shapeBaseline {
				return errRuleOwnership
			}
			if advanceRule(j, &r, ruleRestored) != nil {
				return errRuleOwnership
			}
		case ruleRestored:
			if shape != shapeBaseline || j.replace(&r, nil) != nil {
				return errRuleOwnership
			}
			return nil
		default:
			return errRuleOwnership
		}
	}
}
