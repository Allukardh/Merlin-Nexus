package measureproof

import (
	"net/netip"
	"os"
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

func TestGuardJournalPendingMatrix(t *testing.T) {
	_, r := guardJournalFixture(t)
	for phase := guardAdding; phase <= guardRetained; phase++ {
		r.phase = phase
		for _, shape := range []pilotShape{pilotBaseline,pilotBaseOnly,pilotGuardPair,pilotActive} {
			for _, guard := range []guardObservedShape{guardShapeAbsent,guardShapeExact,guardShapeOther} {
				o := guardPendingObservation{runlock.MarkerPresent,r,shape,guard}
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
	for _, mutate := range []func(*guardJournalRecord){
		func(v *guardJournalRecord){v.scope.boot = "12345678-1234-1234-1234-123456789abd"},
		func(v *guardJournalRecord){v.scope.baseline[0]++},
		func(v *guardJournalRecord){v.scope.index++},
		func(v *guardJournalRecord){v.scope.local = netip.MustParseAddrPort("[2606:4700:4700::1001]:49153")},
		func(v *guardJournalRecord){v.scope.target = netip.MustParseAddrPort("[2606:4700:4700::1111]:444")},
		func(v *guardJournalRecord){v.hook[0]++},
		func(v *guardJournalRecord){v.rule[0]++},
		func(v *guardJournalRecord){v.token[0]++},
		func(v *guardJournalRecord){v.position++},
	} {
		o := guardPendingObservation{runlock.MarkerPresent,r,pilotActive,guardShapeExact}
		mutate(&o.identity)
		if got := classifyGuardPending(r,o); got != guardPendingMismatch {
			t.Fatal(got)
		}
	}
	o := guardPendingObservation{runlock.MarkerAbsent,r,pilotActive,guardShapeExact}
	if got := classifyGuardPending(r,o); got != guardPendingOrphan {
		t.Fatal(got)
	}
	o.marker = runlock.MarkerPresent
	o.guard = guardShapeUnknown
	if got := classifyGuardPending(r,o); got != guardPendingInvalid {
		t.Fatal(got)
	}
}
