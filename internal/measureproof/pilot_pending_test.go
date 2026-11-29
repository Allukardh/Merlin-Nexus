package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPilotPendingPhaseMatrix(t *testing.T) {
	_, p, r := pilotLedgerFixture(t)
	// Columns are baseline, base only, guard pair, active. All other shapes
	// must be mismatches. Unconfirmed add remains uncertain on either side.
	m := pilotPendingMismatch
	a := pilotPendingAddUncertain
	s := pilotPendingStage
	wants := [11][4]pilotPendingClass{
		{s, m, m, m}, {a, a, m, m}, {m, s, m, m}, {m, a, a, m}, {m, m, s, m},
		{m, m, a, a}, {m, m, m, pilotPendingLookup}, {m, m, pilotPendingDelete, pilotPendingDelete}, {m, m, pilotPendingRetained, m},
		{m, m, m, pilotPendingConnect}, {m, m, pilotPendingConnectDelete, pilotPendingConnectDelete},
	}
	for i, row := range wants {
		r.phase = pilotPhase(i + 1)
		for j, want := range row {
			p.shape = pilotShape(j + 1)
			raw, e := p.Run(context.Background(), "ip", "-6", "rule", "show")
			if e != nil {
				t.Fatal(e)
			}
			got := classifyPilotPending(runlock.MarkerPresent, &r, r.boot, raw)
			if got.class != want || got.phase != r.phase || got.shape != p.shape {
				t.Fatal(r.phase, p.shape, got, want)
			}
		}
	}
}
func TestPilotPendingReadOnlyAndIsolation(t *testing.T) {
	f, p, r := pilotLedgerFixture(t)
	ctx := context.Background()
	path := filepath.Join(f.dir, "locks", "control.lock")
	l, e := runlock.Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	if e = stagePilot(ctx, p, f, r); e != nil {
		t.Fatal(e)
	}
	if e = retainPilot(ctx, p, f, r.boot, r.baseline); e != nil {
		t.Fatal(e)
	}
	if _, e = inspectPilotPending(ctx, f.dir, p); !errors.Is(e, runlock.ErrBusy) {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(f.path())
	if e != nil {
		t.Fatal(e)
	}
	n := len(p.ops)
	v, e := inspectPilotPending(ctx, f.dir, p)
	if e != nil || v.class != pilotPendingRetained {
		t.Fatal(v, e)
	}
	old, e := inspectPending(ctx, f.dir, p)
	if e != nil || old.class != pendingPilot {
		t.Fatal(old, e)
	}
	if _, e = observeReadyRecovery(ctx, f.dir, p); e == nil {
		t.Fatal("ordinary recovery adopted pilot")
	}
	after, e := os.ReadFile(f.path())
	if e != nil || string(after) != string(before) || len(p.ops) != n {
		t.Fatal("mutated pilot", e)
	}
	if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal(e)
	}
	if e = os.Remove(path + ".measurement"); e != nil {
		t.Fatal(e)
	}
	v, e = inspectPilotPending(ctx, f.dir, p)
	if e != nil || v.class != pilotPendingOrphan {
		t.Fatal(v, e)
	}
	if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal(e)
	}
}
func TestPilotPendingUnrecordedAndConflicts(t *testing.T) {
	for _, kind := range []string{"none", "marker", "foreign-rules", "boot", "corrupt", "symlink", "controller", "normal-session", "normal-rule", "drift"} {
		t.Run(kind, func(t *testing.T) {
			f, p, r := pilotLedgerFixture(t)
			ctx := context.Background()
			path := filepath.Join(f.dir, "locks", "control.lock")
			l, e := runlock.Acquire(path)
			if e != nil {
				t.Fatal(e)
			}
			if kind != "none" && kind != "foreign-rules" {
				if e = l.BeginMeasurement(); e != nil {
					t.Fatal(e)
				}
			}
			if e = l.Release(); e != nil {
				t.Fatal(e)
			}
			want := pilotPendingInvalid
			var reader EnvironmentReader = p
			switch kind {
			case "none":
				want = pilotPendingAbsent
			case "marker":
				want = pilotPendingUnrecorded
			case "foreign-rules":
				p.shape = pilotGuardPair
				want = pilotPendingUnrecorded
			default:
				if e = f.replace(nil, &r); e != nil {
					t.Fatal(e)
				}
				switch kind {
				case "boot":
					p.boot = "12345678-1234-1234-1234-123456789abd"
					want = pilotPendingBoot
				case "corrupt":
					e = os.WriteFile(f.path(), []byte("bad"), 0600)
				case "symlink":
					if e = os.Remove(f.path()); e == nil {
						e = os.Symlink("missing", f.path())
					}
				case "controller":
					e = os.WriteFile(filepath.Join(f.dir, "committed.json"), []byte("bad"), 0600)
					want = pilotPendingConflict
				case "normal-session":
					e = os.WriteFile((sessionFile{f.dir}).path(), []byte("bad"), 0600)
					want = pilotPendingConflict
				case "normal-rule":
					e = os.WriteFile((ruleFile{f.dir}).path(), []byte("bad"), 0600)
					want = pilotPendingConflict
				case "drift":
					reader = &driftPendingReader{EnvironmentReader: p}
				}
			}
			if e != nil {
				t.Fatal(e)
			}
			got, e := inspectPilotPending(ctx, f.dir, reader)
			if got.class != want || (e != nil) != (want == pilotPendingInvalid) || len(p.ops) != 0 {
				t.Fatal(got, e, want)
			}
		})
	}
}

func TestPilotAppearingAfterReadyObservationBlocksRecovery(t *testing.T) {
	root, p := readyFixture(t, "wgc1", sessionReady, true)
	ctx := context.Background()
	o, e := observeReadyRecovery(ctx, root, p)
	if e != nil {
		t.Fatal(e)
	}
	f := pilotFile{root}
	r := pilotRecord{p.rules.r.boot, [32]byte{1}, pilotBegin}
	if e = f.replace(nil, &r); e != nil {
		t.Fatal(e)
	}
	n := len(p.rules.ops)
	if _, e = observeReadyRecovery(ctx, root, p); e == nil {
		t.Fatal("ordinary observation admitted pilot")
	}
	if e = recoverReady(ctx, root, p, o); !errors.Is(e, runlock.ErrMeasurementPending) || len(p.rules.ops) != n {
		t.Fatal(e, p.rules.ops)
	}
	if _, e = runlock.Acquire(filepath.Join(root, "locks", "control.lock")); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal(e)
	}
}
