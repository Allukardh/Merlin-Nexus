package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Only observation, never a recovery capability or proof of packet drain.
// The existing one-shot ledger has no socket receipt. Any concurrent normal
// session or rule journal is a conflict, not evidence to adopt.
type pilotPendingClass string

const (
	pilotPendingInvalid       pilotPendingClass = "invalid_or_changed_evidence"
	pilotPendingAbsent        pilotPendingClass = "no_pilot_observed"
	pilotPendingOrphan        pilotPendingClass = "pilot_without_marker"
	pilotPendingUnrecorded    pilotPendingClass = "unrecorded_or_marker_only"
	pilotPendingConflict      pilotPendingClass = "other_state_present"
	pilotPendingBoot          pilotPendingClass = "boot_mismatch"
	pilotPendingMismatch      pilotPendingClass = "rule_shape_mismatch"
	pilotPendingAddUncertain  pilotPendingClass = "add_unconfirmed"
	pilotPendingStage         pilotPendingClass = "stage_shape_observed"
	pilotPendingLookup        pilotPendingClass = "lookup_owned_shape_observed"
	pilotPendingConnect       pilotPendingClass = "connect_possible_lookup_owned"
	pilotPendingConnectDelete pilotPendingClass = "post_admission_lookup_delete_unconfirmed"
	pilotPendingDelete        pilotPendingClass = "lookup_delete_shape_observed"
	pilotPendingRetained      pilotPendingClass = "retained_shape_observed"
)

type pilotPendingInspection struct {
	class pilotPendingClass
	phase pilotPhase
	shape pilotShape
}

func classifyPilotPending(marker runlock.MeasurementMarkerState, r *pilotRecord, boot, raw string) pilotPendingInspection {
	out := pilotPendingInspection{class: pilotPendingInvalid}
	if marker != runlock.MarkerAbsent && marker != runlock.MarkerPresent || !validBootID(boot) || !validRead(NativeRead{true, raw}) {
		return out
	}
	out.shape = pilotShapeOf(raw)
	if r == nil {
		out.class = pilotPendingUnrecorded
		if marker == runlock.MarkerAbsent && out.shape == pilotBaseline {
			out.class = pilotPendingAbsent
		}
		return out
	}
	if !r.valid() {
		return out
	}
	out.phase = r.phase
	if marker == runlock.MarkerAbsent {
		out.class = pilotPendingOrphan
		return out
	}
	if r.boot != boot {
		out.class = pilotPendingBoot
		return out
	}
	out.class = pilotPendingMismatch
	switch r.phase {
	case pilotBegin:
		if out.shape == pilotBaseline {
			out.class = pilotPendingStage
		}
	case pilotBaseAdding:
		if out.shape == pilotBaseline || out.shape == pilotBaseOnly {
			out.class = pilotPendingAddUncertain
		}
	case pilotBaseOwned:
		if out.shape == pilotBaseOnly {
			out.class = pilotPendingStage
		}
	case pilotVariantAdding:
		if out.shape == pilotBaseOnly || out.shape == pilotGuardPair {
			out.class = pilotPendingAddUncertain
		}
	case pilotPairOwned:
		if out.shape == pilotGuardPair {
			out.class = pilotPendingStage
		}
	case pilotLookupAdding:
		if out.shape == pilotGuardPair || out.shape == pilotActive {
			out.class = pilotPendingAddUncertain
		}
	case pilotLookupOwned:
		if out.shape == pilotActive {
			out.class = pilotPendingLookup
		}
	case pilotConnectPossible:
		if out.shape == pilotActive {
			out.class = pilotPendingConnect
		}
	case pilotConnectDeleting:
		if out.shape == pilotActive || out.shape == pilotGuardPair {
			out.class = pilotPendingConnectDelete
		}
	case pilotLookupDeleting:
		if out.shape == pilotActive || out.shape == pilotGuardPair {
			out.class = pilotPendingDelete
		}
	case pilotRetained:
		if out.shape == pilotGuardPair {
			out.class = pilotPendingRetained
		}
	}
	return out
}

func pilotAbsent(root string) bool {
	_, e := os.Lstat((pilotFile{root}).path())
	return errors.Is(e, os.ErrNotExist)
}
func pilotOtherStateAbsent(root string) bool {
	if !controllerAbsent(root) {
		return false
	}
	for _, p := range []string{(ruleFile{root}).path(), (sessionFile{root}).path()} {
		if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			return false
		}
	}
	return true
}

// Shared existing flock only; no native mutator or socket. Double observation
// catches persistent drift, not transient external firmware changes. The
// stored baseline digest is not revalidated by this shape-only inspection.
func inspectPilotPending(ctx context.Context, root string, reader EnvironmentReader) (out pilotPendingInspection, err error) {
	out.class = pilotPendingInvalid
	if reader == nil || ctx.Err() != nil || !(ruleFile{root}).private() {
		return out, errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = runlock.InspectMeasurement(filepath.Join(root, "locks", "control.lock"), func(marker runlock.MeasurementMarkerState) error {
		if marker == runlock.MarkerInvalid {
			return errRuleOwnership
		}
		if !pilotOtherStateAbsent(root) {
			out.class = pilotPendingConflict
			return nil
		}
		f := pilotFile{root}
		r, e := f.load()
		if e != nil {
			return errRuleOwnership
		}
		read := func(name string, args ...string) (string, error) {
			if ctx.Err() != nil {
				return "", errRuleOwnership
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
		after, e := f.load()
		if e != nil || (r == nil) != (after == nil) || r != nil && *r != *after || boot != finalBoot || raw != finalRaw || !pilotOtherStateAbsent(root) || ctx.Err() != nil {
			return errRuleOwnership
		}
		out = classifyPilotPending(marker, r, strings.TrimSpace(boot), raw)
		if out.class == pilotPendingInvalid {
			return errRuleOwnership
		}
		return nil
	})
	if err != nil {
		return pilotPendingInspection{class: pilotPendingInvalid}, err
	}
	return out, nil
}

func inspectNativePilotPending(ctx context.Context) (pilotPendingInspection, error) {
	return inspectPilotPending(ctx, "/tmp/nexus", systemio.R4PilotRunner{})
}
