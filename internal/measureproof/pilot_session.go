package measureproof

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"time"
)

var (
	errPilotAdmission = errors.New("guarded pilot admission incomplete")
	errPilotTrial     = errors.New("guarded pilot observation incomplete")
	errPilotRetire    = errors.New("guarded pilot lookup retirement unverified")
)

type pilotSessionBaseline struct {
	record      pilotRecord
	wan, source netip.Addr
	index       uint32
	at          time.Time
}

func (b pilotSessionBaseline) fresh(now time.Time, cell containmentCell) bool {
	age := now.Sub(b.at)
	return b.record.valid() && b.record.phase == pilotBegin && b.index > 0 && b.index <= math.MaxInt32 &&
		publicTarget(b.wan) && publicTarget(b.source) && b.wan != b.source &&
		b.source != cell.target.Addr() && b.wan != cell.target.Addr() &&
		!b.at.IsZero() && age >= 0 && age <= MaxEnvironmentAge
}

// The offline coordinator has no native implementation. A future trusted
// adapter must obtain the baseline under the shared lock with its exclusion
// marker set, and preserve the lock and marker until this call returns.
type pilotSessionPort interface {
	EnvironmentReader
	changePilot(context.Context, pilotOp) error
	// Only the fixed pilot target is in scope. Err denotes execution failure.
	lookupPilot(context.Context, uint32, bool) (output string, exitCode int, err error)
	// Compare an independent current snapshot against the baseline, allowing
	// only the expected owned overlay shown by shape.
	verifyPilotEnvironment(context.Context, pilotSessionBaseline, pilotShape) error
	// Independent proof that the owned lookup can be retired after admission.
	// A successful connect, descriptor close or elapsed time is insufficient.
	provePilotRetirement(context.Context, pilotSessionBaseline) error
}

type pilotSessionRules struct {
	pilotSessionPort
	baseline pilotSessionBaseline
	cell     containmentCell
}

func (p pilotSessionRules) routeIs(ctx context.Context, mark uint32, bound bool, device string, source netip.Addr) bool {
	raw, code, err := p.lookupPilot(ctx, mark, bound)
	got, ok := cycleRouteSource(raw, p.cell.target.Addr(), device, mark)
	return err == nil && code == 0 && ctx.Err() == nil && ok && got == source
}

func (p pilotSessionRules) isProhibited(ctx context.Context, mark uint32) bool {
	raw, code, err := p.lookupPilot(ctx, mark, false)
	return err == nil && ctx.Err() == nil && nativeProhibit(code, raw)
}

func (p pilotSessionRules) provePair(ctx context.Context) error {
	if !p.isProhibited(ctx, p.cell.mark) || !p.isProhibited(ctx, p.cell.mark|1) ||
		!p.routeIs(ctx, 0, false, "ppp0", p.baseline.wan) {
		return errRuleOwnership
	}
	return nil
}

func pilotOwnedLookup(ctx context.Context, rules pilotSessionRules, ledger pilotLedger, phase pilotPhase) bool {
	want := rules.baseline.record
	want.phase = phase
	got, err := ledger.load()
	return err == nil && got != nil && *got == want && observePilot(ctx, rules, want) == pilotActive
}

// The trusted trial must arm the exact observer before invoking admit and
// connect at most once, synchronously, only after admit succeeds. The trial
// owns its TCP and packet sockets. Returning nil means positive observation.
type pilotSessionTrial func(context.Context, func() error) error

type pilotSessionResult struct {
	connectAdmitted bool
	guardRetained   bool
}

func runGuardedPilot(ctx context.Context, port pilotSessionPort, ledger pilotLedger, baseline pilotSessionBaseline, clock func() time.Time, trial pilotSessionTrial) (pilotSessionResult, error) {
	var out pilotSessionResult
	cell := containmentCells(containmentPilot)[0]
	if ctx.Err() != nil || port == nil || ledger == nil || clock == nil || trial == nil ||
		!baseline.fresh(clock(), cell) || port.verifyPilotEnvironment(ctx, baseline, pilotBaseline) != nil ||
		ctx.Err() != nil || !baseline.fresh(clock(), cell) {
		return out, errPilotAdmission
	}
	rules := pilotSessionRules{port, baseline, cell}
	if err := stagePilot(ctx, rules, ledger, baseline.record); err != nil {
		// A failed add can have taken effect without a durable receipt.
		return out, errors.Join(errPilotAdmission, err)
	}

	called, admissionWriteAttempted := false, false
	var admitErr error
	trialErr := trial(ctx, func() error {
		if called {
			admitErr = errPilotAdmission
			return admitErr
		}
		called = true
		if ctx.Err() != nil || !baseline.fresh(clock(), cell) || !pilotOwnedLookup(ctx, rules, ledger, pilotLookupOwned) ||
			port.verifyPilotEnvironment(ctx, baseline, pilotActive) != nil ||
			!rules.routeIs(ctx, 0, false, "ppp0", baseline.wan) ||
			!rules.routeIs(ctx, cell.mark, false, cell.iface, baseline.source) ||
			!rules.routeIs(ctx, cell.mark, true, cell.iface, baseline.source) ||
			!rules.isProhibited(ctx, cell.mark|1) || !pilotOwnedLookup(ctx, rules, ledger, pilotLookupOwned) ||
			ctx.Err() != nil || !baseline.fresh(clock(), cell) {
			admitErr = errPilotAdmission
			return admitErr
		}
		record := baseline.record
		record.phase = pilotLookupOwned
		admissionWriteAttempted = true
		if movePilot(ledger, &record, pilotConnectPossible) != nil ||
			!pilotOwnedLookup(ctx, rules, ledger, pilotConnectPossible) ||
			ctx.Err() != nil || !baseline.fresh(clock(), cell) {
			admitErr = errPilotAdmission
			return admitErr
		}
		out.connectAdmitted = true
		return nil
	})

	// The same exclusive lock covers cleanup even after the observation
	// context expires. Keep the boot-scoped guards and exclusion marker.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), MaxCaptureSpan)
	defer cancel()
	if admissionWriteAttempted && !out.connectAdmitted {
		// A failed or unverified write can have reached disk.
		return out, errors.Join(errPilotRetire, admitErr)
	}
	if out.connectAdmitted {
		if !pilotOwnedLookup(cleanup, rules, ledger, pilotConnectPossible) || port.provePilotRetirement(cleanup, baseline) != nil {
			return out, errPilotRetire
		}
	}
	if err := retirePilotLookup(cleanup, rules, ledger, baseline.record.boot, baseline.record.baseline, out.connectAdmitted); err != nil {
		return out, errors.Join(errPilotRetire, err)
	}
	out.guardRetained = true
	switch {
	case admitErr != nil:
		return out, admitErr
	case trialErr != nil || !out.connectAdmitted || ctx.Err() != nil:
		return out, errPilotTrial
	default:
		return out, nil
	}
}
