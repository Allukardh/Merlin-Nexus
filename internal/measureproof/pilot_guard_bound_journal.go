package measureproof

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// V4 persists the historical audit and independently re-observable
// invariant configuration identities separately. No conversion from a
// V3 record: the missing pre-overlay observation cannot be invented.
// This private record is not a native installation/admission receipt.
type boundGuardJournalRecord struct {
	guard guardJournalRecord
	invariant [32]byte
}

func (r boundGuardJournalRecord) valid() bool {
	return r.guard.valid() && r.guard.position == 1 &&
		r.invariant != ([32]byte{}) && r.invariant != r.guard.scope.baseline
}

// Bind the process-local plan only to an independently collected
// pre-overlay pair and a fresh active RPDB/absent-guard observation.
// No digest is derived from the journal's expected identity. The caller
// still owns exclusion, real socket reservation and runtime proof.
func bindGuardJournal(p pilotGuardStagePlan, before pilotGuardBaselinePair, active pilotGuardInvariant, now time.Time) (boundGuardJournalRecord, error) {
	if !p.valid() || p.attempt.Load() {
		return boundGuardJournalRecord{}, errRuleOwnership
	}
	return bindGuardJournalEvidence(p, before, active, now)
}

// The coordinator consumes the latch before it reads active evidence.
// This helper does not grant an attempt or execute any operation.
func bindGuardJournalEvidence(p pilotGuardStagePlan, before pilotGuardBaselinePair, active pilotGuardInvariant, now time.Time) (boundGuardJournalRecord, error) {
	var zero boundGuardJournalRecord
	if !p.valid() || now.IsZero() ||
		before.audit.digest != p.intent.scope.baseline ||
		before.audit.at.IsZero() || !before.audit.at.Equal(before.invariant.at) ||
		before.invariant.rpdb != pilotBaseline || active.rpdb != pilotActive ||
		!samePilotGuardInvariant(before.invariant, active) ||
		now.Before(active.at) || now.Sub(before.audit.at) > MaxEnvironmentAge {
		return zero, errRuleOwnership
	}
	for _, v := range []pilotGuardInvariant{before.invariant, active} {
		if v.boot != p.intent.scope.boot || v.index != p.intent.scope.index ||
			v.source != p.intent.scope.local.Addr() ||
			v.guard.state != pilotGuardChainAbsent || v.guard.filter != p.filter ||
			v.guard.hook != p.intent.hook || v.guard.position != p.intent.position ||
			v.guard.rule != ([32]byte{}) || v.guard.token != ([32]byte{}) ||
			v.guard.local.IsValid() || v.guard.target.IsValid() {
			return zero, errRuleOwnership
		}
	}
	if before.invariant.current == active.current {
		return zero, errRuleOwnership
	}
	r := boundGuardJournalRecord{guard: p.intent, invariant: before.invariant.baseline}
	if !r.valid() {
		return zero, errRuleOwnership
	}
	return r, nil
}

const boundGuardJournalHeader = "nexus-r4-pilot-v4\n"
const oldGuardJournalHeader = "nexus-r4-pilot-v3\n"
const boundGuardJournalMax = 512

// Use the canonical V3 field encoding, with an explicit new header and
// one independently defined digest field. Never reinterpret V3 as V4.
func encodeBoundGuardJournal(r boundGuardJournalRecord) string {
	return boundGuardJournalHeader + fmt.Sprintf("%x\n", r.invariant) +
		strings.TrimPrefix(encodeGuardJournal(r.guard), oldGuardJournalHeader)
}

func decodeBoundGuardJournal(raw string) (*boundGuardJournalRecord, error) {
	if len(raw) > boundGuardJournalMax || !strings.HasPrefix(raw, boundGuardJournalHeader) {
		return nil, errRuleOwnership
	}
	f := strings.SplitN(strings.TrimPrefix(raw, boundGuardJournalHeader), "\n", 2)
	if len(f) != 2 {
		return nil, errRuleOwnership
	}
	b, e := hex.DecodeString(f[0])
	if e != nil || len(b) != 32 {
		return nil, errRuleOwnership
	}
	guard, e := decodeGuardJournal(oldGuardJournalHeader + f[1])
	if e != nil || guard == nil {
		return nil, errRuleOwnership
	}
	r := boundGuardJournalRecord{guard: *guard}
	copy(r.invariant[:], b)
	if !r.valid() || encodeBoundGuardJournal(r) != raw {
		return nil, errRuleOwnership
	}
	return &r, nil
}

func legalBoundGuardJournalChange(old *boundGuardJournalRecord, next boundGuardJournalRecord) bool {
	if !next.valid() || len(encodeBoundGuardJournal(next)) > boundGuardJournalMax {
		return false
	}
	if old == nil {
		return legalGuardJournalChange(nil, next.guard)
	}
	return old.valid() && old.invariant == next.invariant &&
		legalGuardJournalChange(&old.guard, next.guard)
}

// Same pilot path and exclusion as existing versions. Initial write may
// replace only the exact legacy pre-connect lookup-owned record; no
// upgrade from V3, downgrade, clear, deletion or restart authority.
type boundGuardJournalFile struct{ pilotFile }

func (f boundGuardJournalFile) loadBoundGuard() (*boundGuardJournalRecord, error) {
	if !(ruleFile{f.dir}).private() {
		return nil, errRuleOwnership
	}
	raw, e := systemio.ReadStableRegular(f.path(), boundGuardJournalMax, true, false)
	if e != nil {
		return nil, errRuleOwnership
	}
	return decodeBoundGuardJournal(string(raw))
}

func (f boundGuardJournalFile) replaceBoundGuard(old *boundGuardJournalRecord, next boundGuardJournalRecord) error {
	return f.replaceBoundGuardWith(old, next, f.write)
}

func (f boundGuardJournalFile) replaceBoundGuardWith(old *boundGuardJournalRecord, next boundGuardJournalRecord, write func(string) error) error {
	if write == nil || !legalBoundGuardJournalChange(old, next) {
		return errRuleOwnership
	}
	if old == nil {
		want := pilotRecord{next.guard.scope.boot, next.guard.scope.baseline, pilotLookupOwned}
		got, e := f.pilotFile.load()
		if e != nil || got == nil || *got != want {
			return errRuleOwnership
		}
	} else {
		got, e := f.loadBoundGuard()
		if e != nil || got == nil || *got != *old {
			return errRuleOwnership
		}
	}
	// A returned error is an uncertain completion, never retry authority.
	return write(encodeBoundGuardJournal(next))
}
