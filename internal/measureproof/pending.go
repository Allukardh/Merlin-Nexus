package measureproof

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Inspection is advisory; a v1 inherited marker contains no process/socket
// closure evidence. Even a perfectly matching rule ledger never authorizes
// deletion, dialing, marker removal or automatic recovery.
type pendingClass string

const (
	pendingNone        pendingClass = "none_observed"
	pendingMarkerOnly  pendingClass = "marker_only_baseline"
	pendingOrphan      pendingClass = "journal_without_marker"
	pendingController  pendingClass = "controller_state_present"
	pendingPilot       pendingClass = "pilot_record_present"
	pendingInvalid     pendingClass = "invalid_or_changed_evidence"
	pendingBoot        pendingClass = "boot_mismatch"
	pendingUnconfirmed pendingClass = "unconfirmed_creation"
	pendingMismatch    pendingClass = "rule_shape_mismatch"
	pendingBaseline    pendingClass = "baseline_shape_candidate"
	pendingCleanup     pendingClass = "owned_cleanup_shape_candidate"
)

type pendingInspection struct {
	class   pendingClass
	phase   rulePhase
	shape   ruleShape
	session sessionPhase
}

func classifyPending(marker runlock.MeasurementMarkerState, r *ruleRecord, boot, raw string) pendingInspection {
	out := pendingInspection{class: pendingInvalid}
	if marker != runlock.MarkerAbsent && marker != runlock.MarkerPresent || !validBootID(boot) || !validRead(NativeRead{true, raw}) {
		return out
	}
	if r == nil {
		if !nativeBaseline(raw) {
			out.class = pendingMismatch
			return out
		}
		out.shape = shapeBaseline
		if marker == runlock.MarkerPresent {
			out.class = pendingMarkerOnly
		} else {
			out.class = pendingNone
		}
		return out
	}
	if !r.valid() {
		return out
	}
	out.phase = r.phase
	if marker == runlock.MarkerAbsent {
		out.class = pendingOrphan
		return out
	}
	if r.boot != boot {
		out.class = pendingBoot
		return out
	}
	out.shape = ruleShapeOf(raw, r.cell)
	out.class = pendingMismatch
	switch r.phase {
	case ruleBegin, ruleGuardStarted:
		if out.shape == shapeBaseline {
			out.class = pendingBaseline
		} else if r.phase == ruleGuardStarted && out.shape == shapeGuard {
			out.class = pendingUnconfirmed
		}
	case ruleGuardOwned, ruleLookupStarted:
		if out.shape == shapeGuard {
			out.class = pendingCleanup
		} else if r.phase == ruleLookupStarted && out.shape == shapeBoth {
			out.class = pendingUnconfirmed
		}
	case ruleLookupOwned:
		if out.shape == shapeBoth {
			out.class = pendingCleanup
		}
	case ruleLookupDeleting:
		if out.shape == shapeBoth || out.shape == shapeGuard {
			out.class = pendingCleanup
		}
	case ruleGuardDeleting:
		if out.shape == shapeGuard {
			out.class = pendingCleanup
		} else if out.shape == shapeBaseline {
			out.class = pendingBaseline
		}
	case ruleRestored:
		if out.shape == shapeBaseline {
			out.class = pendingBaseline
		}
	}
	return out
}
func samePendingRecord(a, b *ruleRecord) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// Read-only entry deliberately has no rulePort, journal writer, socket or
// recovery lock. Observe twice under the shared inspection flock; this is
// not an atomic firmware snapshot or proof against transient external drift.
func inspectPending(ctx context.Context, root string, reader EnvironmentReader) (out pendingInspection, err error) {
	out.class = pendingInvalid
	j := ruleFile{root}
	if reader == nil || ctx.Err() != nil || !j.private() {
		return out, errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = runlock.InspectMeasurement(filepath.Join(root, "locks", "control.lock"), func(marker runlock.MeasurementMarkerState) error {
		if marker == runlock.MarkerInvalid {
			return errRuleOwnership
		}
		if !pilotAbsent(root) {
			out.class = pendingPilot
			return nil
		}
		if !controllerAbsent(root) {
			out.class = pendingController
			return nil
		}
		session := sessionFile{root}
		saved, e := session.load()
		if e != nil {
			return errRuleOwnership
		}
		before, e := j.load()
		if e != nil {
			return errRuleOwnership
		}
		read := func(name string, args ...string) (string, error) {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			s, e := reader.Run(ctx, name, args...)
			if e != nil || ctx.Err() != nil || !validRead(NativeRead{true, s}) {
				return "", errRuleOwnership
			}
			return s, nil
		}
		boot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil {
			return e
		}
		raw, e := read("ip", "-6", "rule", "show")
		if e != nil {
			return e
		}
		finalRaw, e := read("ip", "-6", "rule", "show")
		if e != nil {
			return e
		}
		finalBoot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil {
			return e
		}
		finalSession, e := session.load()
		if e != nil || !sameSession(saved, finalSession) {
			return errRuleOwnership
		}
		after, e := j.load()
		if e != nil || !samePendingRecord(before, after) || boot != finalBoot || raw != finalRaw || !controllerAbsent(root) || !pilotAbsent(root) || ctx.Err() != nil {
			return errRuleOwnership
		}
		out = classifyPending(marker, before, strings.TrimSpace(boot), raw)
		if saved != nil {
			if marker != runlock.MarkerPresent || saved.boot != strings.TrimSpace(boot) || before != nil && (before.boot != saved.boot || before.cell != saved.cell) || saved.cell.mark == 0 && before != nil {
				return errRuleOwnership
			}
			// Socket started/finished is possible for a tunnel only after confirmed
			// lookup. Started cannot coexist with a recorded cleanup phase.
			if saved.cell.mark != 0 && (saved.phase == sessionSocketStarted && (before == nil || before.phase != ruleLookupOwned) || saved.phase == sessionSocketFinished && before != nil && before.phase < ruleLookupOwned) {
				return errRuleOwnership
			}
			out.session = saved.phase
		}
		return nil
	})
	if err != nil {
		return pendingInspection{class: pendingInvalid}, err
	}
	return out, nil
}

func inspectNativePending(ctx context.Context) (pendingInspection, error) {
	return inspectPending(ctx, "/tmp/nexus", systemio.R4Runner{})
}
