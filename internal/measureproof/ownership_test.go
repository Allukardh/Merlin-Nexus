package measureproof

import (
	"context"
	"errors"
	"slices"
	"testing"
)

type ruleMem struct {
	record *ruleRecord
	fail   rulePhase
}

func (j *ruleMem) load() (*ruleRecord, error) {
	if j.record == nil {
		return nil, nil
	}
	r := *j.record
	return &r, nil
}
func (j *ruleMem) replace(old, next *ruleRecord) error {
	if (old == nil) != (j.record == nil) || old != nil && *old != *j.record {
		return errors.New("journal changed")
	}
	if next == nil {
		j.record = nil
		return nil
	}
	if next.phase == j.fail {
		return errors.New("write failed")
	}
	r := *next
	j.record = &r
	return nil
}

type ruleFake struct {
	r       ruleRecord
	shape   ruleShape
	ops     []ruleOperation
	fail    ruleOperation
	blocked bool
	foreign bool
}

func (p *ruleFake) Run(_ context.Context, name string, args ...string) (string, error) {
	if name == "cat" {
		return p.r.boot, nil
	}
	if name != "ip" || !slices.Equal(args, []string{"-6", "rule", "show"}) {
		return "", errors.New("scope")
	}
	rows := []string{"0: from all lookup local"}
	prefix := "from all to " + p.r.cell.target.Addr().String() + " fwmark 0x40000000 iif lo "
	if p.shape == shapeBoth {
		rows = append(rows, "10000: "+prefix+"lookup "+p.r.cell.iface)
	}
	if p.shape == shapeGuard || p.shape == shapeBoth {
		rows = append(rows, "10001: "+prefix+"prohibit")
	}
	rows = append(rows, "32766: from all lookup main")
	if p.foreign {
		rows = append(rows, "99: from all lookup foreign")
	}
	s := ""
	for _, v := range rows {
		s += v + "\n"
	}
	return s, nil
}
func (p *ruleFake) proveBlocked(_ context.Context, c cycleCell) error {
	if c != p.r.cell || p.shape != shapeGuard || !p.blocked {
		return errors.New("not blocked")
	}
	return nil
}
func (p *ruleFake) change(_ context.Context, c cycleCell, op ruleOperation) error {
	if c != p.r.cell {
		return errors.New("scope")
	}
	p.ops = append(p.ops, op)
	switch {
	case op == addGuard && p.shape == shapeBaseline:
		p.shape = shapeGuard
	case op == addLookup && p.shape == shapeGuard:
		p.shape = shapeBoth
	case op == deleteLookup && p.shape == shapeBoth:
		p.shape = shapeGuard
	case op == deleteGuard && p.shape == shapeGuard:
		p.shape = shapeBaseline
	default:
		return errors.New("shape")
	}
	if p.fail == op {
		return errors.New("uncertain completion")
	}
	return nil
}
func ruleFixture() (*ruleFake, *ruleMem, ruleRecord) {
	c, _ := makeCycleCell("wgc1", "google")
	r := ruleRecord{"12345678-1234-1234-1234-123456789abc", c, ruleBegin}
	return &ruleFake{r: r, shape: shapeBaseline, blocked: true}, &ruleMem{}, r
}
func TestRuleOwnershipRoundTrip(t *testing.T) {
	p, j, r := ruleFixture()
	ctx := context.Background()
	if e := stageRules(ctx, p, j, r); e != nil {
		t.Fatal(e)
	}
	if j.record.phase != ruleLookupOwned {
		t.Fatal(j.record)
	}
	if e := restoreRules(ctx, p, j, r.boot, r.cell); e != nil {
		t.Fatal(e)
	}
	if j.record != nil || p.shape != shapeBaseline || !slices.Equal(p.ops, []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard}) {
		t.Fatal(j, p.ops)
	}
	if e := restoreRules(ctx, p, j, r.boot, r.cell); e != nil {
		t.Fatal(e)
	}
}
func TestRuleOwnershipUnconfirmedAdds(t *testing.T) {
	for _, op := range []ruleOperation{addGuard, addLookup} {
		p, j, r := ruleFixture()
		p.fail = op
		ctx := context.Background()
		if stageRules(ctx, p, j, r) == nil {
			t.Fatal("uncertain add accepted")
		}
		n := len(p.ops)
		if restoreRules(ctx, p, j, r.boot, r.cell) == nil || len(p.ops) != n || j.record == nil {
			t.Fatal("adopted unconfirmed rule")
		}
	}
	for _, phase := range []rulePhase{ruleGuardOwned, ruleLookupOwned} {
		p, j, r := ruleFixture()
		j.fail = phase
		ctx := context.Background()
		if stageRules(ctx, p, j, r) == nil {
			t.Fatal("receipt failure accepted")
		}
		n := len(p.ops)
		if restoreRules(ctx, p, j, r.boot, r.cell) == nil || len(p.ops) != n {
			t.Fatal("unconfirmed receipt adopted")
		}
	}
}
func TestRuleOwnershipInterruptedDelete(t *testing.T) {
	for _, op := range []ruleOperation{deleteLookup, deleteGuard} {
		p, j, r := ruleFixture()
		ctx := context.Background()
		if e := stageRules(ctx, p, j, r); e != nil {
			t.Fatal(e)
		}
		p.fail = op
		if restoreRules(ctx, p, j, r.boot, r.cell) == nil || j.record == nil {
			t.Fatal("failure hidden")
		}
		p.fail = 0
		if e := restoreRules(ctx, p, j, r.boot, r.cell); e != nil {
			t.Fatal(e)
		}
		if j.record != nil || p.shape != shapeBaseline || !slices.Equal(p.ops, []ruleOperation{addGuard, addLookup, deleteLookup, deleteGuard}) {
			t.Fatal(p.ops, j)
		}
	}
}
func TestRuleOwnershipRecoveryMatrix(t *testing.T) {
	for _, tc := range []struct {
		phase rulePhase
		shape ruleShape
		ok    bool
	}{{ruleBegin, shapeBaseline, true}, {ruleGuardStarted, shapeBaseline, true}, {ruleGuardStarted, shapeGuard, false}, {ruleGuardOwned, shapeBaseline, false}, {ruleGuardOwned, shapeGuard, true}, {ruleLookupStarted, shapeGuard, true}, {ruleLookupStarted, shapeBoth, false}, {ruleLookupOwned, shapeGuard, false}, {ruleLookupOwned, shapeBoth, true}, {ruleLookupDeleting, shapeBoth, true}, {ruleLookupDeleting, shapeGuard, true}, {ruleLookupDeleting, shapeBaseline, false}, {ruleGuardDeleting, shapeGuard, true}, {ruleGuardDeleting, shapeBaseline, true}, {ruleGuardDeleting, shapeBoth, false}, {ruleRestored, shapeBaseline, true}, {ruleRestored, shapeGuard, false}} {
		p, j, r := ruleFixture()
		r.phase = tc.phase
		j.record = &r
		p.shape = tc.shape
		e := restoreRules(context.Background(), p, j, r.boot, r.cell)
		if (e == nil) != tc.ok || !tc.ok && len(p.ops) != 0 || tc.ok && (j.record != nil || p.shape != shapeBaseline) {
			t.Fatalf("%+v err=%v ops=%v", tc, e, p.ops)
		}
	}
}
func TestRuleOwnershipRejectsForeignAndPending(t *testing.T) {
	p, j, r := ruleFixture()
	ctx := context.Background()
	p.foreign = true
	if stageRules(ctx, p, j, r) == nil || len(p.ops) != 0 {
		t.Fatal("foreign baseline accepted")
	}
	p.foreign = false
	if e := stageRules(ctx, p, j, r); e != nil {
		t.Fatal(e)
	}
	n := len(p.ops)
	if stageRules(ctx, p, j, r) == nil || len(p.ops) != n {
		t.Fatal("pending overwritten")
	}
	p.foreign = true
	if restoreRules(ctx, p, j, r.boot, r.cell) == nil || len(p.ops) != n {
		t.Fatal("foreign rule removed")
	}
	p.foreign = false
	p.r.boot = "12345678-1234-1234-1234-123456789abd"
	if restoreRules(ctx, p, j, r.boot, r.cell) == nil || len(p.ops) != n {
		t.Fatal("boot mismatch")
	}
}
func TestRuleOwnershipGuardProof(t *testing.T) {
	p, j, r := ruleFixture()
	ctx := context.Background()
	p.blocked = false
	if stageRules(ctx, p, j, r) == nil || !slices.Equal(p.ops, []ruleOperation{addGuard}) || j.record.phase != ruleGuardOwned {
		t.Fatal("lookup admitted without proof")
	}
	if restoreRules(ctx, p, j, r.boot, r.cell) == nil || p.shape != shapeGuard {
		t.Fatal("uncertain guard released")
	}
	p.blocked = true
	if e := restoreRules(ctx, p, j, r.boot, r.cell); e != nil {
		t.Fatal(e)
	}
}
