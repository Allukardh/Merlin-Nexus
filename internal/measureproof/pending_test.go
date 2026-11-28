package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPendingClassification(t *testing.T) {
	p, _, r := ruleFixture()
	for _, v := range []struct {
		phase rulePhase
		shape ruleShape
		want  pendingClass
	}{
		{ruleBegin, shapeBaseline, pendingBaseline}, {ruleBegin, shapeGuard, pendingMismatch},
		{ruleGuardStarted, shapeBaseline, pendingBaseline}, {ruleGuardStarted, shapeGuard, pendingUnconfirmed},
		{ruleGuardOwned, shapeGuard, pendingCleanup}, {ruleGuardOwned, shapeBaseline, pendingMismatch},
		{ruleLookupStarted, shapeGuard, pendingCleanup}, {ruleLookupStarted, shapeBoth, pendingUnconfirmed},
		{ruleLookupOwned, shapeBoth, pendingCleanup}, {ruleLookupOwned, shapeGuard, pendingMismatch},
		{ruleLookupDeleting, shapeBoth, pendingCleanup}, {ruleLookupDeleting, shapeGuard, pendingCleanup}, {ruleLookupDeleting, shapeBaseline, pendingMismatch},
		{ruleGuardDeleting, shapeGuard, pendingCleanup}, {ruleGuardDeleting, shapeBaseline, pendingBaseline}, {ruleGuardDeleting, shapeBoth, pendingMismatch},
		{ruleRestored, shapeBaseline, pendingBaseline}, {ruleRestored, shapeGuard, pendingMismatch},
	} {
		p.shape = v.shape
		r.phase = v.phase
		raw, e := p.Run(context.Background(), "ip", "-6", "rule", "show")
		if e != nil {
			t.Fatal(e)
		}
		got := classifyPending(runlock.MarkerPresent, &r, r.boot, raw)
		if got.class != v.want || got.phase != v.phase || got.shape != v.shape {
			t.Fatal(v, got)
		}
	}
	p.shape = shapeBaseline
	raw, _ := p.Run(context.Background(), "ip", "-6", "rule", "show")
	for _, v := range []struct {
		marker runlock.MeasurementMarkerState
		record *ruleRecord
		boot   string
		want   pendingClass
	}{
		{runlock.MarkerAbsent, nil, r.boot, pendingNone}, {runlock.MarkerPresent, nil, r.boot, pendingMarkerOnly}, {runlock.MarkerAbsent, &r, r.boot, pendingOrphan}, {runlock.MarkerPresent, &r, "12345678-1234-1234-1234-123456789abd", pendingBoot}, {runlock.MarkerInvalid, &r, r.boot, pendingInvalid},
	} {
		if got := classifyPending(v.marker, v.record, v.boot, raw); got.class != v.want {
			t.Fatal(v, got)
		}
	}
}

type driftPendingReader struct {
	EnvironmentReader
	n int
}

func (r *driftPendingReader) Run(ctx context.Context, name string, args ...string) (string, error) {
	s, e := r.EnvironmentReader.Run(ctx, name, args...)
	r.n++
	if r.n == 3 {
		s += "\n99: from all lookup foreign"
	}
	return s, e
}
func TestInspectPendingReadOnly(t *testing.T) {
	root, p, _ := lockedFixture(t, "wgc1", "google")
	path := filepath.Join(root, "locks", "control.lock")
	lock, e := runlock.Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = lock.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	j := ruleFile{root}
	if e = stageRules(context.Background(), p, j, p.rules.r); e != nil {
		t.Fatal(e)
	}
	if _, e = inspectPending(context.Background(), root, p); !errors.Is(e, runlock.ErrBusy) {
		t.Fatal(e)
	}
	if e = lock.Release(); e != nil {
		t.Fatal(e)
	}
	n := len(p.rules.ops)
	before, e := os.ReadFile(j.path())
	if e != nil {
		t.Fatal(e)
	}
	report, e := inspectPending(context.Background(), root, p)
	if e != nil || report.class != pendingCleanup || report.phase != ruleLookupOwned {
		t.Fatal(report, e)
	}
	after, e := os.ReadFile(j.path())
	if e != nil || string(before) != string(after) || n != len(p.rules.ops) {
		t.Fatal("inspection mutated journal or rules", e)
	}
	if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal("writer admitted", e)
	}
	report, e = inspectPending(context.Background(), root, &driftPendingReader{EnvironmentReader: p})
	if e == nil || report.class != pendingInvalid {
		t.Fatal(report, e)
	}
	if e = os.WriteFile(filepath.Join(root, "committed.json"), []byte("pending"), 0600); e != nil {
		t.Fatal(e)
	}
	report, e = inspectPending(context.Background(), root, p)
	if e != nil || report.class != pendingController {
		t.Fatal(report, e)
	}
}
