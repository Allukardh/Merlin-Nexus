package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type lockedFake struct {
	*cycleFake
	rules *ruleFake
}

func (f *lockedFake) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "cat" || name == "ip" && slices.Equal(args, []string{"-6", "rule", "show"}) {
		return f.rules.Run(ctx, name, args...)
	}
	return f.cycleFake.Run(ctx, name, args...)
}
func (f *lockedFake) change(ctx context.Context, c cycleCell, op ruleOperation) error {
	e := f.rules.change(ctx, c, op)
	f.active = f.rules.shape == shapeBoth
	return e
}
func (f *lockedFake) proveBlocked(ctx context.Context, c cycleCell) error {
	return f.rules.proveBlocked(ctx, c)
}
func lockedFixture(t *testing.T, iface, endpoint string) (string, *lockedFake, *fakeSocket) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	f := cycleFixture(iface, endpoint)
	p, _, r := ruleFixture()
	r.cell = f.c
	p.r = r
	return root, &lockedFake{f, p}, &fakeSocket{c: f.c, src: netip.MustParseAddr("2001:db8::2"), status: TCPConnected}
}
func TestLockedCycleMatrix(t *testing.T) {
	for _, iface := range []string{"ppp0", "wgc1", "wgc2", "wgc3", "wgc4", "wgc5"} {
		for _, endpoint := range []string{"cloudflare", "google"} {
			t.Run(iface+"/"+endpoint, func(t *testing.T) {
				root, p, s := lockedFixture(t, iface, endpoint)
				path := filepath.Join(root, "locks", "control.lock")
				open := func() (cellSocket, error) {
					if _, e := runlock.Acquire(path); !errors.Is(e, runlock.ErrBusy) {
						t.Fatal("lock not held", e)
					}
					if _, e := os.Lstat(path + ".measurement"); e != nil {
						t.Fatal(e)
					}
					return s, nil
				}
				b, e := runLockedCycle(context.Background(), root, iface, endpoint, p, open, cycleTestClock())
				if e != nil || !b.valid || p.rules.shape != shapeBaseline {
					t.Fatal(b.valid, e, p.rules.shape)
				}
				if iface == "ppp0" && len(p.rules.ops) != 0 || iface != "ppp0" && !slices.Equal(p.rules.ops, []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard}) {
					t.Fatal(p.rules.ops)
				}
				lock, e := runlock.Acquire(path)
				if e != nil {
					t.Fatal(e)
				}
				_ = lock.Release()
				if v, e := (ruleFile{root}).load(); v != nil || e != nil {
					t.Fatal(v, e)
				}
			})
		}
	}
}
func TestLockedCycleUncertainty(t *testing.T) {
	for _, v := range []struct {
		iface, fault string
		op           ruleOperation
		uncertain    bool
	}{{"wgc1", "close", 0, true}, {"ppp0", "close", 0, true}, {"wgc1", "prepare", 0, false}, {"wgc1", "", addGuard, true}, {"wgc1", "", deleteLookup, true}} {
		t.Run(v.iface+v.fault+string(rune('0'+v.op)), func(t *testing.T) {
			root, p, s := lockedFixture(t, v.iface, "google")
			s.fault = v.fault
			p.rules.fail = v.op
			b, e := runLockedCycle(context.Background(), root, v.iface, "google", p, func() (cellSocket, error) { return s, nil }, cycleTestClock())
			if b.valid || e == nil || errors.Is(e, errCycleUncertain) != v.uncertain {
				t.Fatal(b.valid, e)
			}
			path := filepath.Join(root, "locks", "control.lock")
			l, e := runlock.Acquire(path)
			if v.uncertain {
				if !errors.Is(e, runlock.ErrMeasurementPending) {
					t.Fatal(e)
				}
			} else {
				if e != nil || p.rules.shape != shapeBaseline {
					t.Fatal(e, p.rules.shape)
				}
				_ = l.Release()
			}
			if v.fault == "close" && v.iface == "wgc1" && p.rules.shape != shapeBoth {
				t.Fatal("protection removed")
			}
		})
	}
}
func TestLockedCycleRefusesControllerState(t *testing.T) {
	for _, name := range []string{"transaction.json", "committed.json", ruleFileName} {
		root, p, _ := lockedFixture(t, "wgc1", "google")
		if e := os.WriteFile(filepath.Join(root, name), []byte("pending"), 0600); e != nil {
			t.Fatal(e)
		}
		b, e := runLockedCycle(context.Background(), root, "wgc1", "google", p, func() (cellSocket, error) { t.Fatal("socket opened"); return nil, nil }, cycleTestClock())
		if b.valid || e == nil || len(p.rules.ops) != 0 {
			t.Fatal(b.valid, e, p.rules.ops)
		}
	}
}
