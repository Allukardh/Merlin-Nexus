package measureproof

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Reuse the existing phase matrix, without claiming that the historical
// route outcomes were re-observed. V4 compares only its separately stored
// invariant digest against the independently captured invariant.
func classifyBoundGuardPending(r boundGuardJournalRecord, marker runlock.MeasurementMarkerState, v pilotGuardInvariant) guardPendingClass {
	if !r.valid() || v.baseline == ([32]byte{}) || v.current == ([32]byte{}) ||
		!validBootID(v.boot) || v.index == 0 || !publicTarget(v.source) || v.at.IsZero() ||
		v.guard.filter == ([32]byte{}) || v.guard.hook == ([32]byte{}) || v.guard.position == 0 {
		return guardPendingInvalid
	}
	o := guardPendingObservation{
		marker: marker, boot: v.boot, index: v.index,
		hook: v.guard.hook, position: v.guard.position, rpdb: v.rpdb, complete: true,
	}
	switch v.guard.state {
	case pilotGuardChainAbsent:
		o.guard = guardShapeAbsent
	case pilotGuardChainExact:
		o.guard = guardShapeExact
		o.matches = 1
	default:
		return guardPendingInvalid
	}
	// Do not erase inconsistent identity fields even for an absent guard.
	// The shared classifier rejects unexpected tuple/token/rule evidence.
	o.local, o.target, o.rule, o.token = v.guard.local, v.guard.target, v.guard.rule, v.guard.token
	s := r.guard.scope
	scopeMatches := v.baseline == r.invariant && v.boot == s.boot &&
		v.index == s.index && v.source == s.local.Addr() &&
		v.guard.hook == r.guard.hook && v.guard.position == r.guard.position
	// o.baseline deliberately remains zero: no historical route replay.
	return classifyGuardPendingWithScope(r.guard, o, scopeMatches)
}

// Private read-only inspection. The collector itself performs two full
// captures; no journal data is passed to it, not even a tuple selector.
// The shared lock excludes cooperative writers, not firmware or external
// tools. A stable classification is not authority to mutate or recover.
func inspectBoundGuardPending(ctx context.Context, root string, reader EnvironmentReader, clock func() time.Time) (out guardPendingInspection, err error) {
	invalid := guardPendingInspection{class: guardPendingInvalid}
	out = invalid
	if reader == nil || clock == nil || ctx.Err() != nil || !(ruleFile{root}).private() {
		return out, errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, MaxCaptureSpan)
	defer cancel()
	err = runlock.InspectMeasurement(filepath.Join(root, "locks", "control.lock"), func(marker runlock.MeasurementMarkerState) error {
		if marker == runlock.MarkerInvalid || ctx.Err() != nil {
			return errRuleOwnership
		}
		if !pilotOtherStateAbsent(root) {
			out.class = guardPendingConflict
			return nil
		}
		f := boundGuardJournalFile{pilotFile{root}}
		info, e := os.Lstat(f.path())
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errRuleOwnership
		}
		sameFile := func() bool {
			after, e := os.Lstat(f.path())
			return e == nil && os.SameFile(info, after) && info.Mode() == after.Mode() &&
				info.Size() == after.Size() && info.ModTime().Equal(after.ModTime())
		}
		r, e := f.loadBoundGuard()
		if e != nil || r == nil || !sameFile() {
			return errRuleOwnership
		}
		start := clock()
		read := func(name string, args ...string) (string, error) {
			if ctx.Err() != nil {
				return "", errRuleOwnership
			}
			raw, e := reader.Run(ctx, name, args...)
			if e != nil || ctx.Err() != nil || !validRead(NativeRead{true, raw}) {
				return "", errRuleOwnership
			}
			return raw, nil
		}
		boot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil || !validBootID(strings.TrimSpace(boot)) {
			return errRuleOwnership
		}
		rules, e := read("ip", "-6", "rule", "show")
		if e != nil || pilotShapeOf(rules) == pilotUnknown {
			return errRuleOwnership
		}
		v, e := observePilotGuardInvariant(ctx, reader, clock)
		if e != nil || v.boot != strings.TrimSpace(boot) || v.rpdb != pilotShapeOf(rules) {
			return errRuleOwnership
		}
		finalRules, e := read("ip", "-6", "rule", "show")
		if e != nil || finalRules != rules {
			return errRuleOwnership
		}
		finalBoot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil || finalBoot != boot {
			return errRuleOwnership
		}
		after, e := f.loadBoundGuard()
		end := clock()
		if e != nil || after == nil || *after != *r || !sameFile() ||
			!pilotOtherStateAbsent(root) || ctx.Err() != nil || start.IsZero() ||
			v.at.Before(start) || end.Before(v.at) || end.Sub(start) > MaxCaptureSpan {
			return errRuleOwnership
		}
		class := classifyBoundGuardPending(*r, marker, v)
		if class == guardPendingInvalid {
			return errRuleOwnership
		}
		out = guardPendingInspection{class, r.guard.phase}
		return nil
	})
	if err != nil {
		return invalid, err
	}
	return out, nil
}
