package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type pilotFake struct {
	boot    string
	shape   pilotShape
	fail    pilotOp
	ops     []pilotOp
	blocked bool
	foreign bool
}

func (p *pilotFake) Run(_ context.Context, name string, args ...string) (string, error) {
	if name == "cat" && slices.Equal(args, []string{"/proc/sys/kernel/random/boot_id"}) {
		return p.boot, nil
	}
	if name != "ip" || !slices.Equal(args, []string{"-6", "rule", "show"}) {
		return "", errRuleOwnership
	}
	c := containmentCells(containmentPilot)[0]
	rows, _ := containmentRows(containmentPilot, nil)
	switch p.shape {
	case pilotBaseline:
		rows = []string{rows[0], rows[3]}
	case pilotBaseOnly:
		rows = []string{rows[0], rows[1], rows[3]}
	case pilotActive:
		rows, _ = containmentRows(containmentPilot, &c)
	}
	if p.foreign {
		rows = append(rows, "999: from all lookup foreign")
	}
	return strings.Join(rows, "\n"), nil
}
func (p *pilotFake) provePair(context.Context) error {
	if p.blocked && p.shape == pilotGuardPair {
		return nil
	}
	return errRuleOwnership
}
func (p *pilotFake) changePilot(_ context.Context, op pilotOp) error {
	switch {
	case op == pilotAddBase && p.shape == pilotBaseline:
		p.shape = pilotBaseOnly
	case op == pilotAddVariant && p.shape == pilotBaseOnly:
		p.shape = pilotGuardPair
	case op == pilotAddLookup && p.shape == pilotGuardPair:
		p.shape = pilotActive
	case op == pilotDeleteLookup && p.shape == pilotActive:
		p.shape = pilotGuardPair
	default:
		return errRuleOwnership
	}
	p.ops = append(p.ops, op)
	if op == p.fail {
		return errRuleOwnership
	}
	return nil
}
func pilotLedgerFixture(t *testing.T) (pilotFile, *pilotFake, pilotRecord) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	_, _, r := ruleFixture()
	return pilotFile{root}, &pilotFake{boot: r.boot, shape: pilotBaseline, blocked: true}, pilotRecord{r.boot, [32]byte{1}, pilotBegin}
}
func TestPilotLedgerRetained(t *testing.T) {
	f, p, r := pilotLedgerFixture(t)
	ctx := context.Background()
	path := filepath.Join(f.dir, "locks", "control.lock")
	l, e := runlock.Acquire(path)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Release()
	if e = l.BeginMeasurement(); e != nil {
		t.Fatal(e)
	}
	if e = stagePilot(ctx, p, f, r); e != nil {
		t.Fatal(e)
	}
	if e = retainPilot(ctx, p, f, r.boot, r.baseline); e != nil {
		t.Fatal(e)
	}
	got, e := f.load()
	if e != nil || got == nil || got.phase != pilotRetained || p.shape != pilotGuardPair || !slices.Equal(p.ops, []pilotOp{pilotAddBase, pilotAddVariant, pilotAddLookup, pilotDeleteLookup}) {
		t.Fatal(got, e, p.ops)
	}
	if f.replace(got, nil) == nil || stagePilot(ctx, p, f, r) == nil {
		t.Fatal("reuse or clear")
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal(e)
	}
	// Even losing the marker cannot override retained guard evidence.
	if e = os.Remove(path + ".measurement"); e != nil {
		t.Fatal(e)
	}
	if _, e = runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		t.Fatal(e)
	}
}
func TestPilotLedgerInterruptedAdds(t *testing.T) {
	for _, op := range []pilotOp{pilotAddBase, pilotAddVariant, pilotAddLookup} {
		f, p, r := pilotLedgerFixture(t)
		p.fail = op
		ctx := context.Background()
		if stagePilot(ctx, p, f, r) == nil {
			t.Fatal("uncertain add accepted")
		}
		got, e := f.load()
		if e != nil || got == nil || got.phase != pilotPhase(2*op) {
			t.Fatal(got, e)
		}
		n := len(p.ops)
		p.fail = 0
		if stagePilot(ctx, p, f, r) == nil || retainPilot(ctx, p, f, r.boot, r.baseline) == nil || len(p.ops) != n {
			t.Fatal("adopted uncertain add")
		}
	}
}
func TestPilotLedgerInterruptedDelete(t *testing.T) {
	f, p, r := pilotLedgerFixture(t)
	ctx := context.Background()
	if e := stagePilot(ctx, p, f, r); e != nil {
		t.Fatal(e)
	}
	p.fail = pilotDeleteLookup
	if retainPilot(ctx, p, f, r.boot, r.baseline) == nil {
		t.Fatal("uncertain delete accepted")
	}
	got, e := f.load()
	if e != nil || got == nil || got.phase != pilotLookupDeleting {
		t.Fatal(got, e)
	}
	p.fail = 0
	if e = retainPilot(ctx, p, f, r.boot, r.baseline); e != nil || len(p.ops) != 4 || p.shape != pilotGuardPair {
		t.Fatal(e, p.ops)
	}
}
func TestPilotLedgerRefusesDrift(t *testing.T) {
	for _, kind := range []string{"boot", "foreign", "lost-guard", "digest", "proof"} {
		t.Run(kind, func(t *testing.T) {
			f, p, r := pilotLedgerFixture(t)
			ctx := context.Background()
			if kind == "proof" {
				p.blocked = false
				if stagePilot(ctx, p, f, r) == nil || len(p.ops) != 2 {
					t.Fatal(p.ops)
				}
				return
			}
			if e := stagePilot(ctx, p, f, r); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "boot":
				p.boot = "12345678-1234-1234-1234-123456789abd"
			case "foreign":
				p.foreign = true
			case "lost-guard":
				p.shape = pilotBaseOnly
			case "digest":
				r.baseline[0]++
			}
			if retainPilot(ctx, p, f, r.boot, r.baseline) == nil || len(p.ops) != 3 {
				t.Fatal(kind, p.ops)
			}
		})
	}
}
func TestPilotLedgerCanonical(t *testing.T) {
	f, _, r := pilotLedgerFixture(t)
	if e := f.replace(nil, &r); e != nil {
		t.Fatal(e)
	}
	next := r
	next.phase = pilotPairOwned
	if f.replace(&r, &next) == nil {
		t.Fatal("phase skipped")
	}
	for _, raw := range []string{encodePilot(r) + "extra", strings.Replace(encodePilot(r), "wgc1", "wgc2", 1), strings.Repeat("x", 513)} {
		if e := os.WriteFile(f.path(), []byte(raw), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := f.load(); e == nil {
			t.Fatal("bad record accepted")
		}
	}
	if e := os.Remove(f.path()); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("missing", f.path()); e != nil {
		t.Fatal(e)
	}
	if _, e := f.load(); e == nil {
		t.Fatal("symlink accepted")
	}
}

func TestPilotLedgerPhaseVersions(t *testing.T) {
	_, _, r := pilotLedgerFixture(t)
	for phase := pilotBegin; phase <= pilotConnectDeleting; phase++ {
		r.phase = phase
		raw := encodePilot(r)
		got, err := decodePilot(raw)
		wantVersion, wrongVersion := "nexus-r4-pilot-v1", "nexus-r4-pilot-v2"
		if phase == pilotConnectPossible || phase == pilotConnectDeleting {
			wantVersion, wrongVersion = wrongVersion, wantVersion
		}
		if err != nil || got == nil || *got != r || !strings.HasPrefix(raw, wantVersion+"\n") {
			t.Fatal(phase, got, err)
		}
		if got, err := decodePilot(strings.Replace(raw, wantVersion, wrongVersion, 1)); err == nil || got != nil {
			t.Fatal("accepted inconsistent format", phase)
		}
	}
}
