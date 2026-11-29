package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func guardJournalFixture(t *testing.T) (guardJournalFile, guardJournalRecord) {
	t.Helper()
	f, _, legacy := pilotLedgerFixture(t)
	// Populate the exact existing journal through its legal transitions.
	cur := legacy
	if err := f.replace(nil, &cur); err != nil {
		t.Fatal(err)
	}
	for cur.phase != pilotLookupOwned {
		if err := advancePilot(f, &cur); err != nil {
			t.Fatal(err)
		}
	}
	r := guardJournalRecord{
		scope: pilotEgressScope{cur.boot, cur.baseline, 3,
			netip.MustParseAddrPort("[2606:4700:4700::1001]:49152"),
			containmentCells(containmentPilot)[0].target},
		hook: [32]byte{1}, rule: [32]byte{2}, token: [32]byte{3},
		position: 1, phase: guardAdding,
	}
	return guardJournalFile{f}, r
}

func TestGuardJournalCanonicalAndCompatibility(t *testing.T) {
	f, r := guardJournalFixture(t)
	if got, err := f.pilotFile.load(); err != nil || got.phase != pilotLookupOwned {
		t.Fatal(got, err)
	}
	for phase := guardAdding; phase <= guardRetained; phase++ {
		r.phase = phase
		raw := encodeGuardJournal(r)
		got, err := decodeGuardJournal(raw)
		if err != nil || got == nil || *got != r || len(raw) > 512 {
			t.Fatal(got, err)
		}
		for _, bad := range []string{raw+"x", strings.Replace(raw,"v3","v2",1),
			strings.Replace(raw,":49152",":0",1), strings.Replace(raw,"\n3\n","\n03\n",1)} {
			if _, err := decodeGuardJournal(bad); err == nil {
				t.Fatal("accepted noncanonical", bad)
			}
		}
		if _, err := decodePilot(raw); err == nil {
			t.Fatal("legacy reader accepted v3")
		}
	}
}

func TestGuardJournalWriteAhead(t *testing.T) {
	f, r := guardJournalFixture(t)
	bad := r
	bad.scope.baseline[0]++
	if f.replaceGuard(nil,bad) == nil {
		t.Fatal("wrong legacy baseline")
	}
	bad = r
	bad.phase = guardOwned
	if f.replaceGuard(nil,bad) == nil {
		t.Fatal("skipped intent")
	}
	if err := f.replaceGuard(nil,r); err != nil {
		t.Fatal(err)
	}
	if f.replaceGuard(nil,r) == nil {
		t.Fatal("restarted intent")
	}
	for r.phase < guardRetained {
		next := r
		next.phase++
		bad := next
		bad.token[0]++
		if f.replaceGuard(&r,bad) == nil {
			t.Fatal("identity changed")
		}
		if err := f.replaceGuard(&r,next); err != nil {
			t.Fatal(err)
		}
		got, err := f.loadGuard()
		if err != nil || got == nil || *got != next {
			t.Fatal(got,err)
		}
		if f.replaceGuard(&r,next) == nil {
			t.Fatal("stale expected record")
		}
		if _, err := f.pilotFile.load(); err == nil {
			t.Fatal("legacy path did not fail closed")
		}
		r = next
	}
	if f.replaceGuard(&r,r) == nil {
		t.Fatal("reused retained guard")
	}
	if err := os.WriteFile(f.path(), []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.loadGuard(); err == nil {
		t.Fatal("accepted corrupt record")
	}
}

func guardObserved(r guardJournalRecord, shape pilotShape, guard guardObservedShape) guardPendingObservation {
	o := guardPendingObservation{
		marker: runlock.MarkerPresent, boot: r.scope.boot, baseline: r.scope.baseline,
		index: r.scope.index, hook: r.hook, position: r.position, complete: true,
		rpdb: shape, guard: guard,
	}
	if guard == guardShapeExact {
		o.matches, o.local, o.target, o.rule, o.token = 1, r.scope.local, r.scope.target, r.rule, r.token
	}
	return o
}

func TestGuardJournalPendingMatrix(t *testing.T) {
	_, r := guardJournalFixture(t)
	for phase := guardAdding; phase <= guardRetained; phase++ {
		r.phase = phase
		for _, shape := range []pilotShape{pilotBaseline,pilotBaseOnly,pilotGuardPair,pilotActive} {
			for _, guard := range []guardObservedShape{guardShapeAbsent,guardShapeExact,guardShapeOther} {
				o := guardObserved(r,shape,guard)
				want := guardPendingMismatch
				switch {
				case phase == guardAdding && shape == pilotActive && guard != guardShapeOther:
					want = guardPendingAddUncertain
				case guard == guardShapeExact:
					switch {
					case phase == guardOwned && shape == pilotActive:
						want = guardPendingOwnedObserved
					case phase == guardConnectPossible && shape == pilotActive:
						want = guardPendingConnect
					case phase == guardConnectDeleting && (shape == pilotActive || shape == pilotGuardPair):
						want = guardPendingDelete
					case phase == guardRetained && shape == pilotGuardPair:
						want = guardPendingRetained
					}
				}
				if got := classifyGuardPending(r,o); got != want {
					t.Fatal(phase,shape,guard,got,want)
				}
			}
		}
	}
}

func TestGuardJournalPendingIdentityMismatch(t *testing.T) {
	_, r := guardJournalFixture(t)
	r.phase = guardConnectPossible
	for _, mutate := range []func(*guardPendingObservation){
		func(v *guardPendingObservation){v.boot = "12345678-1234-1234-1234-123456789abd"},
		func(v *guardPendingObservation){v.baseline[0]++},
		func(v *guardPendingObservation){v.index++},
		func(v *guardPendingObservation){v.local = netip.MustParseAddrPort("[2606:4700:4700::1001]:49153")},
		func(v *guardPendingObservation){v.target = netip.MustParseAddrPort("[2606:4700:4700::1111]:444")},
		func(v *guardPendingObservation){v.hook[0]++},
		func(v *guardPendingObservation){v.rule[0]++},
		func(v *guardPendingObservation){v.token[0]++},
		func(v *guardPendingObservation){v.position++},
	} {
		o := guardObserved(r,pilotActive,guardShapeExact)
		mutate(&o)
		if got := classifyGuardPending(r,o); got != guardPendingMismatch {
			t.Fatal(got)
		}
	}
	o := guardObserved(r,pilotActive,guardShapeExact)
	o.marker = runlock.MarkerAbsent
	if got := classifyGuardPending(r,o); got != guardPendingOrphan {
		t.Fatal(got)
	}
	o.marker = runlock.MarkerPresent
	o.guard = guardShapeUnknown
	if got := classifyGuardPending(r,o); got != guardPendingInvalid {
		t.Fatal(got)
	}
}

func TestGuardJournalAbsentVersusMatching(t *testing.T) {
	_, r := guardJournalFixture(t)
	absent := guardObserved(r, pilotActive, guardShapeAbsent)
	if got := classifyGuardPending(r, absent); got != guardPendingAddUncertain {
		t.Fatal(got)
	}
	// No token or tuple can be fabricated as evidence of an absent rule.
	for _, change := range []func(*guardPendingObservation){
		func(o *guardPendingObservation){o.rule = r.rule},
		func(o *guardPendingObservation){o.token = r.token},
		func(o *guardPendingObservation){o.local = r.scope.local},
		func(o *guardPendingObservation){o.target = r.scope.target},
		func(o *guardPendingObservation){o.matches = 1},
		func(o *guardPendingObservation){o.hook[0]++},
		func(o *guardPendingObservation){o.position++},
	} {
		o := absent
		change(&o)
		if got := classifyGuardPending(r,o); got != guardPendingMismatch {
			t.Fatal(got)
		}
	}
	exact := guardObserved(r,pilotActive,guardShapeExact)
	if got := classifyGuardPending(r,exact); got != guardPendingAddUncertain {
		t.Fatal("matching pre-existing rule adopted",got)
	}
	exact.matches = 2
	if got := classifyGuardPending(r,exact); got != guardPendingMismatch {
		t.Fatal("duplicate accepted",got)
	}
	absent.complete = false
	if got := classifyGuardPending(r,absent); got != guardPendingInvalid {
		t.Fatal("incomplete enumeration accepted",got)
	}
}

func TestGuardJournalUncertainWrites(t *testing.T) {
	for _, committed := range []bool{false,true} {
		for phase := guardAdding; phase <= guardRetained; phase++ {
			f, r := guardJournalFixture(t)
			var old *guardJournalRecord
			for p := guardAdding; p < phase; p++ {
				next := r
				next.phase = p
				if err := f.replaceGuard(old,next); err != nil { t.Fatal(err) }
				old = &next
			}
			r.phase = phase
			injected := errors.New("uncertain writer completion")
			err := f.replaceGuardWith(old,r,func(raw string) error {
				if committed {
					if e := f.write(raw); e != nil { t.Fatal(e) }
				}
				return injected
			})
			if !errors.Is(err,injected) { t.Fatal(err) }
			got, err := f.loadGuard()
			switch {
			case committed:
				if err != nil || got == nil || *got != r { t.Fatal(got,err) }
			case old != nil:
				if err != nil || got == nil || *got != *old { t.Fatal(got,err) }
			default:
				legacy, e := f.pilotFile.load()
				if err == nil || e != nil || legacy == nil || legacy.phase != pilotLookupOwned {
					t.Fatal(got,err,legacy,e)
				}
			}
			// Either outcome blocks normal controller acquisition even if
			// the marker is missing. A persisted phase is not a native receipt.
			lockPath := filepath.Join(f.dir,"locks","control.lock")
			if l, e := runlock.Acquire(lockPath); !errors.Is(e,runlock.ErrMeasurementPending) {
				if l != nil { _ = l.Release() }
				t.Fatal("orphan journal did not block",e)
			}
		}
	}
}

func TestGuardJournalLegacyPathsFailClosed(t *testing.T) {
	f,r := guardJournalFixture(t)
	if err := f.replaceGuard(nil,r); err != nil { t.Fatal(err) }
	before,err := os.ReadFile(f.path())
	if err != nil { t.Fatal(err) }
	p := &pilotFake{boot:r.scope.boot,shape:pilotActive,blocked:true}
	ctx := context.Background()
	legacy := pilotRecord{r.scope.boot,r.scope.baseline,pilotBegin}
	if stagePilot(ctx,p,f.pilotFile,legacy) == nil || retainPilot(ctx,p,f.pilotFile,r.scope.boot,r.scope.baseline) == nil ||
		retirePilotLookup(ctx,p,f.pilotFile,r.scope.boot,r.scope.baseline,true) == nil {
		t.Fatal("legacy mutation accepted v3")
	}
	after,err := os.ReadFile(f.path())
	if err != nil || string(after) != string(before) || len(p.ops) != 0 { t.Fatal(err,p.ops) }
}
