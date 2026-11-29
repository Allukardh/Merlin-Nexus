package measureproof

import (
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// A recovery observation is private, process-local and bound to one marker.
// Only READY is eligible: no descriptor was ever requested by this session.
// FINISHED proves descriptor closure, not absence of residual TCP traffic.
type readyRecovery struct {
	marker  runlock.MeasurementIdentity
	session sessionRecord
	rule    *ruleRecord
	raw     string
}

func readReady(ctx context.Context, root string, p EnvironmentReader) (readyRecovery, error) {
	var out readyRecovery
	if p == nil || ctx.Err() != nil || !(ruleFile{root}).private() || !controllerAbsent(root) || !pilotAbsent(root) {
		return out, errRuleOwnership
	}
	s, e := (sessionFile{root}).load()
	if e != nil || s == nil || s.phase != sessionReady {
		return out, errRuleOwnership
	}
	r, e := (ruleFile{root}).load()
	if e != nil || r != nil && (r.boot != s.boot || r.cell != s.cell || s.cell.mark == 0) {
		return out, errRuleOwnership
	}
	boot, e := p.Run(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	if e != nil || !validRead(NativeRead{true, boot}) || strings.TrimSpace(boot) != s.boot {
		return out, errRuleOwnership
	}
	raw, e := p.Run(ctx, "ip", "-6", "rule", "show")
	if e != nil || ctx.Err() != nil {
		return out, errRuleOwnership
	}
	class := classifyPending(runlock.MarkerPresent, r, s.boot, raw).class
	if class != pendingMarkerOnly && class != pendingBaseline && class != pendingCleanup {
		return out, errRuleOwnership
	}
	out.session = *s
	out.rule = r
	out.raw = raw
	return out, nil
}
func sameReady(a, b readyRecovery) bool {
	return a.session == b.session && samePendingRecord(a.rule, b.rule) && a.raw == b.raw
}
func observeReadyRecovery(ctx context.Context, root string, p EnvironmentReader) (out readyRecovery, err error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	id, e := runlock.ObserveMeasurement(filepath.Join(root, "locks", "control.lock"), func() error {
		a, e := readReady(ctx, root, p)
		if e != nil {
			return e
		}
		b, e := readReady(ctx, root, p)
		if e != nil || !sameReady(a, b) {
			return errRuleOwnership
		}
		out = a
		return nil
	})
	if e != nil {
		return readyRecovery{}, e
	}
	out.marker = id
	return out, nil
}

// The recovery adapter has no socket and refuses adds. Revalidate session
// and controller absence at every native deletion and prohibit proof.
type readyCleanupPort struct {
	rulePort
	root    string
	session sessionRecord
}

func (p readyCleanupPort) check(ctx context.Context) bool {
	s, e := (sessionFile{p.root}).load()
	return e == nil && s != nil && *s == p.session && controllerAbsent(p.root) && pilotAbsent(p.root) && ctx.Err() == nil
}
func (p readyCleanupPort) change(ctx context.Context, c cycleCell, op ruleOperation) error {
	if !p.check(ctx) || c != p.session.cell || op != deleteLookup && op != deleteGuard {
		return errRuleOwnership
	}
	return p.rulePort.change(ctx, c, op)
}
func (p readyCleanupPort) proveBlocked(ctx context.Context, c cycleCell) error {
	if !p.check(ctx) || c != p.session.cell {
		return errRuleOwnership
	}
	return p.rulePort.proveBlocked(ctx, c)
}

// Explicit internal recovery only. No CLI, native entry or automatic caller.
// An interruption before final marker removal may leave marker-only evidence;
// that intentionally remains blocked rather than guessing completion.
func recoverReady(ctx context.Context, root string, p rulePort, expected readyRecovery) error {
	if p == nil || ctx.Err() != nil || !expected.session.valid() || expected.session.phase != sessionReady || !(ruleFile{root}).private() {
		return errRuleOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	return runlock.RecoverMeasurement(filepath.Join(root, "locks", "control.lock"), expected.marker, func() error {
		current, e := readReady(ctx, root, p)
		if e != nil || !sameReady(expected, current) {
			return errRuleOwnership
		}
		again, e := readReady(ctx, root, p)
		if e != nil || !sameReady(current, again) {
			return errRuleOwnership
		}
		port := readyCleanupPort{p, root, current.session}
		j := ruleFile{root}
		if current.rule != nil {
			if e := restoreRules(ctx, port, j, current.session.boot, current.session.cell); e != nil {
				return e
			}
		}
		final, e := readReady(ctx, root, p)
		if e != nil || final.rule != nil || final.session != current.session || !nativeBaseline(final.raw) {
			return errRuleOwnership
		}
		again, e = readReady(ctx, root, p)
		if e != nil || !sameReady(final, again) {
			return errRuleOwnership
		}
		return (sessionFile{root}).replace(&final.session, nil)
	})
}
