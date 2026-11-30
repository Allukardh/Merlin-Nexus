package measureproof

import (
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// V3 is a private offline persistence model, not an admission or native
// firewall adapter. It occupies the existing pilot journal path so the
// existing exclusion checks still fail closed, including with older readers.
type guardJournalPhase uint8

const (
	guardAdding guardJournalPhase = iota + 1
	guardOwned
	guardConnectPossible
	guardConnectDeleting
	guardRetained
)

type guardJournalRecord struct {
	scope pilotEgressScope
	// Canonical hook/chain identity and exact rule identity, including
	// position and an independently allocated per-attempt ownership token.
	// A future adapter must define and validate the canonical native input.
	hook, rule, token [32]byte
	position uint32
	phase guardJournalPhase
}

func (r guardJournalRecord) valid() bool {
	s := r.scope
	return validBootID(s.boot) && s.baseline != ([32]byte{}) &&
		s.index > 0 && s.index <= math.MaxInt32 &&
		s.local.IsValid() && s.local.Port() != 0 && publicTarget(s.local.Addr()) &&
		s.target == containmentCells(containmentPilot)[0].target &&
		s.local.Addr() != s.target.Addr() &&
		r.hook != ([32]byte{}) && r.rule != ([32]byte{}) && r.token != ([32]byte{}) &&
		r.position > 0 && r.phase >= guardAdding && r.phase <= guardRetained
}

func encodeGuardJournal(r guardJournalRecord) string {
	s := r.scope
	return fmt.Sprintf("nexus-r4-pilot-v3\n%s\n%x\n%d\n%s\n%s\n%x\n%x\n%x\n%d\n%d\n",
		s.boot, s.baseline, s.index, s.local, s.target, r.hook, r.rule, r.token, r.position, r.phase)
}

func decodeGuardJournal(raw string) (*guardJournalRecord, error) {
	f := strings.Split(raw, "\n")
	if len(f) != 12 || f[0] != "nexus-r4-pilot-v3" {
		return nil, errRuleOwnership
	}
	r := guardJournalRecord{}
	r.scope.boot = f[1]
	for _, p := range []struct {
		dst *[32]byte
		src string
	}{{&r.scope.baseline, f[2]}, {&r.hook, f[6]}, {&r.rule, f[7]}, {&r.token, f[8]}} {
		b, e := hex.DecodeString(p.src)
		if e != nil || len(b) != len(p.dst) {
			return nil, errRuleOwnership
		}
		copy(p.dst[:], b)
	}
	index, e1 := strconv.ParseUint(f[3], 10, 32)
	local, e2 := netip.ParseAddrPort(f[4])
	target, e3 := netip.ParseAddrPort(f[5])
	position, e4 := strconv.ParseUint(f[9], 10, 32)
	phase, e5 := strconv.ParseUint(f[10], 10, 8)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return nil, errRuleOwnership
	}
	r.scope.index, r.scope.local, r.scope.target = uint32(index), local, target
	r.position, r.phase = uint32(position), guardJournalPhase(phase)
	if !r.valid() || encodeGuardJournal(r) != raw {
		return nil, errRuleOwnership
	}
	return &r, nil
}

func legalGuardJournalChange(old *guardJournalRecord, next guardJournalRecord) bool {
	if !next.valid() {
		return false
	}
	if old == nil {
		return next.phase == guardAdding
	}
	if !old.valid() || old.phase == guardRetained || next.phase != old.phase+1 {
		return false
	}
	copyOld := *old
	copyOld.phase = next.phase
	return copyOld == next
}

// Reuses the existing atomic fsync/rename/directory-sync writer. Initial
// transition is allowed only from the exact legacy pre-connect lookup-owned
// record. This is a journal operation, not proof that installation is safe;
// the future adapter must independently establish absence and own the lock.
// No downgrade, clearing, guard deletion or restart admission is exposed.
type guardJournalFile struct{ pilotFile }

func (f guardJournalFile) loadGuard() (*guardJournalRecord, error) {
	if !(ruleFile{f.dir}).private() {
		return nil, errRuleOwnership
	}
	raw, e := systemio.ReadStableRegular(f.path(), 512, true, false)
	if e != nil {
		return nil, errRuleOwnership
	}
	return decodeGuardJournal(string(raw))
}

func (f guardJournalFile) replaceGuard(old *guardJournalRecord, next guardJournalRecord) error {
	return f.replaceGuardWith(old, next, f.write)
}

// The private writer seam models uncertain completion; callers must stop on
// any error, not retry a journal mutation based on a subsequent read.
func (f guardJournalFile) replaceGuardWith(old *guardJournalRecord, next guardJournalRecord, write func(string) error) error {
	if write == nil || !legalGuardJournalChange(old, next) {
		return errRuleOwnership
	}
	if old == nil {
		want := pilotRecord{next.scope.boot, next.scope.baseline, pilotLookupOwned}
		cur, e := f.pilotFile.load()
		if e != nil || cur == nil || *cur != want {
			return errRuleOwnership
		}
	} else {
		cur, e := f.loadGuard()
		if e != nil || cur == nil || *cur != *old {
			return errRuleOwnership
		}
	}
	return write(encodeGuardJournal(next))
}

type guardObservedShape uint8

const (
	guardShapeUnknown guardObservedShape = iota
	guardShapeAbsent
	guardShapeExact
	guardShapeOther
)

type guardPendingClass string

const (
	guardPendingInvalid guardPendingClass = "invalid_guard_evidence"
	guardPendingOrphan guardPendingClass = "guard_without_marker"
	guardPendingMismatch guardPendingClass = "guard_identity_or_shape_mismatch"
	guardPendingAddUncertain guardPendingClass = "guard_add_unconfirmed"
	guardPendingOwnedObserved guardPendingClass = "guard_owned_shape_observed"
	guardPendingConnect guardPendingClass = "guard_connect_possible"
	guardPendingDelete guardPendingClass = "guard_post_admission_delete_unconfirmed"
	guardPendingRetained guardPendingClass = "guard_retained_shape_observed"
)

// Query identity lives in the journal, not the observation. The observer
// independently enumerates the effective hook and scope, including rules
// matching the intended semantics anywhere in that hook. The slot is the
// expected insertion position (or observed exact position if present).
// An absent rule has no observed tuple, token or rule digest.
type guardPendingObservation struct {
	marker runlock.MeasurementMarkerState
	boot string
	baseline [32]byte
	index uint32
	hook [32]byte
	position uint32
	complete bool
	// Exact means one matching rule, no conflicting/duplicate rule; Other
	// covers conflicting, ambiguous or displaced rules. This must come
	// from complete independent enumeration, not a single matched row.
	rpdb pilotShape
	guard guardObservedShape
	matches uint32
	local, target netip.AddrPort
	rule, token [32]byte
}

func (o guardPendingObservation) matchesScope(r guardJournalRecord) bool {
	return o.boot == r.scope.boot && o.baseline == r.scope.baseline &&
		o.index == r.scope.index && o.hook == r.hook && o.position == r.position
}

func (o guardPendingObservation) matchesShape(r guardJournalRecord) bool {
	switch o.guard {
	case guardShapeAbsent:
		return o.matches == 0 && o.local == (netip.AddrPort{}) && o.target == (netip.AddrPort{}) &&
			o.rule == ([32]byte{}) && o.token == ([32]byte{})
	case guardShapeExact:
		return o.matches == 1 && o.local == r.scope.local && o.target == r.scope.target &&
			o.rule == r.rule && o.token == r.token
	default:
		return false
	}
}

// Pure read-only classification. No class confers a recovery capability,
// even if both sides of an interrupted install show the expected shape.
func classifyGuardPending(r guardJournalRecord, o guardPendingObservation) guardPendingClass {
	return classifyGuardPendingWithScope(r, o, o.matchesScope(r))
}

// The phase/shape matrix is shared, but the identity domains are not.
// V4 computes its independent scope comparison outside this function.
func classifyGuardPendingWithScope(r guardJournalRecord, o guardPendingObservation, scopeMatches bool) guardPendingClass {
	if !r.valid() || (o.marker != runlock.MarkerAbsent && o.marker != runlock.MarkerPresent) ||
		!o.complete || o.guard == guardShapeUnknown || o.guard > guardShapeOther ||
		o.rpdb == pilotUnknown || o.rpdb > pilotActive {
		return guardPendingInvalid
	}
	if o.marker == runlock.MarkerAbsent {
		return guardPendingOrphan
	}
	if !scopeMatches || !o.matchesShape(r) {
		return guardPendingMismatch
	}
	if r.phase == guardAdding && o.rpdb == pilotActive &&
		(o.guard == guardShapeAbsent || o.guard == guardShapeExact) {
		return guardPendingAddUncertain
	}
	if o.guard != guardShapeExact {
		return guardPendingMismatch
	}
	switch r.phase {
	case guardOwned:
		if o.rpdb == pilotActive {
			return guardPendingOwnedObserved
		}
	case guardConnectPossible:
		if o.rpdb == pilotActive {
			return guardPendingConnect
		}
	case guardConnectDeleting:
		if o.rpdb == pilotActive || o.rpdb == pilotGuardPair {
			return guardPendingDelete
		}
	case guardRetained:
		if o.rpdb == pilotGuardPair {
			return guardPendingRetained
		}
	}
	return guardPendingMismatch
}
