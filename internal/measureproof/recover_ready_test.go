package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func readyFixture(t *testing.T, iface string, phase sessionPhase, stage bool) (string, *lockedFake) {
	t.Helper()
	root, p, _ := lockedFixture(t, iface, "google")
	l, e := runlock.Acquire(filepath.Join(root, "locks", "control.lock"))
	if e != nil {
		t.Fatal(e)
	}
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	r := sessionRecord{p.rules.r.boot, p.c, sessionReady}
	s := sessionFile{root}
	if e = s.replace(nil, &r); e != nil {
		t.Fatal(e)
	}
	if stage {
		if e = stageRules(context.Background(), p, ruleFile{root}, p.rules.r); e != nil {
			t.Fatal(e)
		}
	}
	for r.phase < phase {
		n := r
		n.phase++
		if e = s.replace(&r, &n); e != nil {
			t.Fatal(e)
		}
		r = n
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	return root, p
}
func TestReadyRecovery(t *testing.T) {
	for _, v := range []struct {
		iface string
		stage bool
	}{{"ppp0", false}, {"wgc1", false}, {"wgc1", true}} {
		root, p := readyFixture(t, v.iface, sessionReady, v.stage)
		ctx := context.Background()
		o, e := observeReadyRecovery(ctx, root, p)
		if e != nil {
			t.Fatal(e)
		}
		if e = recoverReady(ctx, root, p, o); e != nil {
			t.Fatal(e)
		}
		if p.rules.shape != shapeBaseline {
			t.Fatal(p.rules.shape)
		}
		if v.stage && !slices.Equal(p.rules.ops, []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard}) || !v.stage && len(p.rules.ops) != 0 {
			t.Fatal(p.rules.ops)
		}
		path := filepath.Join(root, "locks", "control.lock")
		l, e := runlock.Acquire(path)
		if e != nil {
			t.Fatal(e)
		}
		_ = l.Release()
		if e = recoverReady(ctx, root, p, o); e == nil {
			t.Fatal("observation replayed")
		}
	}
}
func TestReadyRecoveryInterruptedDelete(t *testing.T) {
	for _, op := range []ruleOperation{deleteLookup, deleteGuard} {
		root, p := readyFixture(t, "wgc1", sessionReady, true)
		ctx := context.Background()
		o, e := observeReadyRecovery(ctx, root, p)
		if e != nil {
			t.Fatal(e)
		}
		p.rules.fail = op
		if e = recoverReady(ctx, root, p, o); e == nil {
			t.Fatal("uncertain delete admitted")
		}
		p.rules.fail = 0
		n := len(p.rules.ops)
		if e = recoverReady(ctx, root, p, o); e == nil || len(p.rules.ops) != n {
			t.Fatal("stale observation accepted", e)
		}
		o, e = observeReadyRecovery(ctx, root, p)
		if e != nil {
			t.Fatal(e)
		}
		if e = recoverReady(ctx, root, p, o); e != nil {
			t.Fatal(e)
		}
		if !slices.Equal(p.rules.ops, []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard}) {
			t.Fatal(p.rules.ops)
		}
	}
}
func TestReadyRecoveryRejectsUncertain(t *testing.T) {
	for _, kind := range []string{"started", "finished", "missing-session", "foreign", "boot", "controller", "marker-replaced", "rule-changed", "busy"} {
		t.Run(kind, func(t *testing.T) {
			phase := sessionReady
			if kind == "started" {
				phase = sessionSocketStarted
			}
			if kind == "finished" {
				phase = sessionSocketFinished
			}
			root, p := readyFixture(t, "wgc1", phase, true)
			ctx := context.Background()
			n := len(p.rules.ops)
			path := filepath.Join(root, "locks", "control.lock")
			if kind == "started" || kind == "finished" {
				if _, e := observeReadyRecovery(ctx, root, p); e == nil {
					t.Fatal("socket attempted")
				}
				return
			}
			o, e := observeReadyRecovery(ctx, root, p)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "missing-session":
				e = os.Remove((sessionFile{root}).path())
			case "foreign":
				p.rules.foreign = true
			case "boot":
				p.rules.r.boot = "12345678-1234-1234-1234-123456789abd"
			case "controller":
				e = os.WriteFile(filepath.Join(root, "transaction.json"), []byte("pending"), 0600)
			case "marker-replaced":
				e = os.Rename(path+".measurement", path+".old")
				if e == nil {
					e = os.WriteFile(path+".measurement", []byte("nexus-measurement-v1\n"), 0600)
				}
			case "rule-changed":
				p.rules.shape = shapeGuard
			case "busy":
				e = runlock.InspectMeasurement(path, func(runlock.MeasurementMarkerState) error {
					if x := recoverReady(ctx, root, p, o); !errors.Is(x, runlock.ErrBusy) {
						t.Fatal(x)
					}
					return nil
				})
				if e != nil {
					t.Fatal(e)
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = recoverReady(ctx, root, p, o); e == nil || len(p.rules.ops) != n {
				t.Fatal("uncertain recovery admitted", e)
			}
			if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
				t.Fatal(e)
			}
		})
	}
}
