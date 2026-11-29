package measureproof

import (
	"context"
	"os"
	"path/filepath"
	"net/netip"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// The selectors locate the intended rule, but do not disclose its expected
// token, digest, baseline or journal phase. The future trusted enumerator
// must derive all observed fields from the actual environment.
type guardPendingQuery struct {
	local, target netip.AddrPort
	index uint32
	hook [32]byte
	position uint32
}

type guardPendingSnapshot struct {
	observation guardPendingObservation
	// Canonical fingerprint of the complete observed hook/environment,
	// independent of counters and the requested journal identity.
	fingerprint [32]byte
}

type guardPendingReader interface {
	EnvironmentReader
	readGuardPending(context.Context, guardPendingQuery) (guardPendingSnapshot, error)
}

type guardPendingInspection struct {
	class guardPendingClass
	phase guardJournalPhase
}

const guardPendingConflict guardPendingClass = "guard_other_state_present"

// No writer, socket, or recovery capability is returned. No native reader
// implements this port yet. The lock excludes cooperating writers only;
// double snapshots cannot prove continuity against external firmware.
func inspectGuardPending(ctx context.Context, root string, reader guardPendingReader) (out guardPendingInspection, err error) {
	invalid := guardPendingInspection{class: guardPendingInvalid}
	out = invalid
	if reader == nil || ctx.Err() != nil || !(ruleFile{root}).private() {
		return out, errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err = runlock.InspectMeasurement(filepath.Join(root, "locks", "control.lock"), func(marker runlock.MeasurementMarkerState) error {
		if marker == runlock.MarkerInvalid || ctx.Err() != nil {
			return errRuleOwnership
		}
		if !pilotOtherStateAbsent(root) {
			out.class = guardPendingConflict
			return nil
		}
		f := guardJournalFile{pilotFile{root}}
		info, e := os.Lstat(f.path())
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return errRuleOwnership
		}
		sameFile := func() bool {
			after, e := os.Lstat(f.path())
			return e == nil && os.SameFile(info, after) && info.Mode() == after.Mode() &&
				info.Size() == after.Size() && info.ModTime().Equal(after.ModTime())
		}
		r, e := f.loadGuard()
		if e != nil || r == nil || !sameFile() {
			return errRuleOwnership
		}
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
		raw, e := read("ip", "-6", "rule", "show")
		if e != nil {
			return e
		}
		q := guardPendingQuery{r.scope.local, r.scope.target, r.scope.index, r.hook, r.position}
		snapshot := func() (guardPendingSnapshot, error) {
			if ctx.Err() != nil {
				return guardPendingSnapshot{}, errRuleOwnership
			}
			s, e := reader.readGuardPending(ctx, q)
			// The coordinator alone supplies marker, boot and RPDB shape.
			if e != nil || ctx.Err() != nil || s.fingerprint == ([32]byte{}) ||
				s.observation.marker != "" || s.observation.boot != "" || s.observation.rpdb != pilotUnknown {
				return guardPendingSnapshot{}, errRuleOwnership
			}
			return s, nil
		}
		first, e := snapshot()
		if e != nil {
			return e
		}
		second, e := snapshot()
		if e != nil || first != second {
			return errRuleOwnership
		}
		finalRaw, e := read("ip", "-6", "rule", "show")
		if e != nil {
			return e
		}
		finalBoot, e := read("cat", "/proc/sys/kernel/random/boot_id")
		if e != nil {
			return e
		}
		after, e := f.loadGuard()
		if e != nil || after == nil || *after != *r || !sameFile() || raw != finalRaw || boot != finalBoot ||
			!pilotOtherStateAbsent(root) || ctx.Err() != nil {
			return errRuleOwnership
		}
		o := first.observation
		o.marker, o.boot, o.rpdb = marker, strings.TrimSpace(boot), pilotShapeOf(raw)
		class := classifyGuardPending(*r, o)
		if class == guardPendingInvalid {
			return errRuleOwnership
		}
		out = guardPendingInspection{class, r.phase}
		return nil
	})
	if err != nil {
		return invalid, err
	}
	return out, nil
}
