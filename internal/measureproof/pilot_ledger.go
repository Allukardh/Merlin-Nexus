package measureproof

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// One-shot pilot contract only. Callers must hold the shared exclusive lock,
// establish actual admission separately and preserve the exclusion marker.
// No native adapter, socket admission or guard deletion is provided here.
type pilotPhase uint8

const (
	pilotBegin pilotPhase = iota + 1
	pilotBaseAdding
	pilotBaseOwned
	pilotVariantAdding
	pilotPairOwned
	pilotLookupAdding
	pilotLookupOwned
	pilotLookupDeleting
	pilotRetained
	// Keep historical phase numbers stable. These two states require v2.
	pilotConnectPossible
	pilotConnectDeleting
)

type pilotRecord struct {
	boot     string
	baseline [32]byte
	phase    pilotPhase
}

func (r pilotRecord) valid() bool {
	return validBootID(r.boot) && r.baseline != ([32]byte{}) && r.phase >= pilotBegin && r.phase <= pilotConnectDeleting
}
func legalPilotChange(old, next *pilotRecord) bool {
	if next == nil || !next.valid() {
		return false
	}
	if old == nil {
		return next.phase == pilotBegin
	}
	if !old.valid() || old.boot != next.boot || old.baseline != next.baseline {
		return false
	}
	switch old.phase {
	case pilotLookupOwned:
		return next.phase == pilotLookupDeleting || next.phase == pilotConnectPossible
	case pilotConnectPossible:
		return next.phase == pilotConnectDeleting
	case pilotConnectDeleting:
		return next.phase == pilotRetained
	case pilotRetained:
		return false
	default:
		return next.phase == old.phase+1
	}
}

type pilotLedger interface {
	load() (*pilotRecord, error)
	replace(*pilotRecord, *pilotRecord) error
}
type pilotFile struct{ dir string }

func (f pilotFile) path() string { return filepath.Join(f.dir, runlock.MeasurementPilotName) }
func encodePilot(r pilotRecord) string {
	version := 1
	if r.phase == pilotConnectPossible || r.phase == pilotConnectDeleting {
		version = 2
	}
	return fmt.Sprintf("nexus-r4-pilot-v%d\n%s\nwgc1\n[2606:4700:4700::1111]:443\n%x\n%d\n", version, r.boot, r.baseline, r.phase)
}
func decodePilot(raw string) (*pilotRecord, error) {
	fields := strings.Split(raw, "\n")
	if len(fields) != 7 {
		return nil, errRuleOwnership
	}
	n, e := strconv.ParseUint(fields[5], 10, 8)
	if e != nil {
		return nil, errRuleOwnership
	}
	b, e := hex.DecodeString(fields[4])
	if e != nil || len(b) != 32 {
		return nil, errRuleOwnership
	}
	r := pilotRecord{boot: fields[1], phase: pilotPhase(n)}
	copy(r.baseline[:], b)
	if !r.valid() || encodePilot(r) != raw {
		return nil, errRuleOwnership
	}
	return &r, nil
}
func (f pilotFile) load() (*pilotRecord, error) {
	if !(ruleFile{f.dir}).private() {
		return nil, errRuleOwnership
	}
	b, e := systemio.ReadStableRegular(f.path(), 512, true, false)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, errRuleOwnership
	}
	return decodePilot(string(b))
}
func (f pilotFile) replace(old, next *pilotRecord) error {
	if !legalPilotChange(old, next) {
		return errRuleOwnership
	}
	cur, e := f.load()
	if e != nil || (cur == nil) != (old == nil) || cur != nil && *cur != *old {
		return errRuleOwnership
	}
	return f.write(encodePilot(*next))
}

// Caller must hold the shared lock and compare the exact previous record.
func (f pilotFile) write(raw string) error {
	tmp, e := os.CreateTemp(f.dir, ".measurement-pilot-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if _, e = tmp.WriteString(raw); e != nil {
		return e
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Rename(tmp.Name(), f.path()); e != nil {
		return e
	}
	d, e := os.Open(f.dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

type pilotShape uint8

const (
	pilotUnknown pilotShape = iota
	pilotBaseline
	pilotBaseOnly
	pilotGuardPair
	pilotActive
)

func pilotShapeOf(raw string) pilotShape {
	if !validRead(NativeRead{true, raw}) {
		return pilotUnknown
	}
	if nativeBaseline(raw) {
		return pilotBaseline
	}
	c := containmentCells(containmentPilot)[0]
	if containmentPolicy(raw, containmentPilot, &c) {
		return pilotActive
	}
	if containmentPolicy(raw, containmentPilot, nil) {
		return pilotGuardPair
	}
	rows, _ := containmentRows(containmentPilot, nil)
	if slices.Equal(nativeRows(raw), []string{rows[0], rows[1], rows[3]}) {
		return pilotBaseOnly
	}
	return pilotUnknown
}

type pilotOp uint8

const (
	pilotAddBase pilotOp = iota + 1
	pilotAddVariant
	pilotAddLookup
	pilotDeleteLookup
)

type pilotPort interface {
	EnvironmentReader
	// Proof must check both actual prohibit results and unmarked WAN identity.
	provePair(context.Context) error
	// Scope is fixed to the single pilot. No delete-guard operation exists.
	changePilot(context.Context, pilotOp) error
}

func observePilot(ctx context.Context, p pilotPort, r pilotRecord) pilotShape {
	if ctx.Err() != nil || !r.valid() {
		return pilotUnknown
	}
	boot, e := p.Run(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	if e != nil || !validRead(NativeRead{true, boot}) || strings.TrimSpace(boot) != r.boot {
		return pilotUnknown
	}
	raw, e := p.Run(ctx, "ip", "-6", "rule", "show")
	if e != nil || ctx.Err() != nil {
		return pilotUnknown
	}
	return pilotShapeOf(raw)
}
func advancePilot(j pilotLedger, r *pilotRecord) error {
	return movePilot(j, r, r.phase+1)
}

func movePilot(j pilotLedger, r *pilotRecord, phase pilotPhase) error {
	n := *r
	n.phase = phase
	if j.replace(r, &n) != nil {
		return errRuleOwnership
	}
	*r = n
	return nil
}

// Never resume an add: a matching rule after uncertain completion is not
// proof of ownership. Only a new empty ledger may begin a pilot.
func stagePilot(ctx context.Context, p pilotPort, j pilotLedger, r pilotRecord) error {
	if p == nil || j == nil || r.phase != pilotBegin || !r.valid() {
		return errRuleOwnership
	}
	old, e := j.load()
	if e != nil || old != nil || observePilot(ctx, p, r) != pilotBaseline || j.replace(nil, &r) != nil {
		return errRuleOwnership
	}
	for _, s := range []struct {
		before, after pilotShape
		op            pilotOp
	}{{pilotBaseline, pilotBaseOnly, pilotAddBase}, {pilotBaseOnly, pilotGuardPair, pilotAddVariant}, {pilotGuardPair, pilotActive, pilotAddLookup}} {
		if s.op == pilotAddLookup && (p.provePair(ctx) != nil || observePilot(ctx, p, r) != pilotGuardPair) {
			return errRuleOwnership
		}
		if advancePilot(j, &r) != nil || observePilot(ctx, p, r) != s.before || p.changePilot(ctx, s.op) != nil || observePilot(ctx, p, r) != s.after || advancePilot(j, &r) != nil {
			return errRuleOwnership
		}
	}
	return nil
}

// Retire the owned lookup only, after the caller independently establishes
// it is safe to do so. This is NOT socket closure/recovery authorization.
// Guards and ledger remain for the boot, even on success. No reuse or clear.
func retainPilot(ctx context.Context, p pilotPort, j pilotLedger, boot string, digest [32]byte) error {
	return retirePilotLookup(ctx, p, j, boot, digest, false)
}

// An admission grant can have led to a connect even if the process died
// before reporting it. Only the current session may spend fresh retirement
// evidence. A deletion begun after admission cannot be replayed here.
func retirePilotLookup(ctx context.Context, p pilotPort, j pilotLedger, boot string, digest [32]byte, admitted bool) error {
	return retirePilotLookupChecked(ctx, p, j, boot, digest, admitted, nil)
}

// Post-admission retirement requires a fresh independent proof at each
// mutation boundary. The callback is session-local, not recovery authority.
func retirePilotLookupChecked(ctx context.Context, p pilotPort, j pilotLedger, boot string, digest [32]byte, admitted bool, check func(context.Context) error) error {
	if p == nil || j == nil || ctx.Err() != nil || admitted && check == nil {
		return errRuleOwnership
	}
	old, e := j.load()
	if e != nil || old == nil || !old.valid() || old.boot != boot || old.baseline != digest {
		return errRuleOwnership
	}
	r := *old
	owned, deleting := pilotLookupOwned, pilotLookupDeleting
	if admitted {
		owned, deleting = pilotConnectPossible, pilotConnectDeleting
		if r.phase != owned {
			return errRuleOwnership
		}
	}
	fresh := func() bool {
		return ctx.Err() == nil && (!admitted || check(ctx) == nil) && ctx.Err() == nil
	}
	if r.phase == owned {
		if observePilot(ctx, p, r) != pilotActive || !fresh() || movePilot(j, &r, deleting) != nil {
			return errRuleOwnership
		}
	}
	if r.phase == deleting {
		shape := observePilot(ctx, p, r)
		// An unexplained disappearance after the admitted delete intent
		// is not our deletion receipt. Never adopt it or replay the delete.
		if admitted && shape != pilotActive {
			return errRuleOwnership
		}
		if shape == pilotActive {
			cur, err := j.load()
			if err != nil || cur == nil || *cur != r || !fresh() ||
				p.changePilot(ctx, pilotDeleteLookup) != nil || observePilot(ctx, p, r) != pilotGuardPair {
				return errRuleOwnership
			}
		} else if shape != pilotGuardPair {
			return errRuleOwnership
		}
		if p.provePair(ctx) != nil || observePilot(ctx, p, r) != pilotGuardPair || movePilot(j, &r, pilotRetained) != nil {
			return errRuleOwnership
		}
	}
	if r.phase != pilotRetained || observePilot(ctx, p, r) != pilotGuardPair || p.provePair(ctx) != nil || observePilot(ctx, p, r) != pilotGuardPair {
		return errRuleOwnership
	}
	return nil
}
