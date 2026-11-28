package measureproof

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// The only concrete composition of the R4 contracts. Still private: no
// command, worker or ranking entry can invoke it. The diagnostic baseline
// must be free of ANY controller journal or committed state, even idle.
type lockedDriver struct {
	rulePort
	journal ruleJournal
	session sessionFile
	boot    string
	cell    cycleCell
	open    socketOpen
	clock   func() time.Time
}

func (d lockedDriver) stage(ctx context.Context, c cycleCell) error {
	if c != d.cell {
		return errRuleOwnership
	}
	return stageRules(ctx, d.rulePort, d.journal, ruleRecord{d.boot, c, ruleBegin})
}
func (d lockedDriver) restore(ctx context.Context, c cycleCell) error {
	if c != d.cell {
		return errRuleOwnership
	}
	return restoreRules(ctx, d.rulePort, d.journal, d.boot, c)
}
func (d lockedDriver) dial(ctx context.Context, c cycleCell, src netip.Addr, index uint32) (cycleDial, error) {
	if c != d.cell {
		return cycleDial{}, errSocketProof
	}
	record, e := d.journal.load()
	if e != nil {
		return cycleDial{}, errSocketProof
	}
	if c.mark != 0 {
		if record == nil || *record != (ruleRecord{d.boot, c, ruleLookupOwned}) || observeRules(ctx, d.rulePort, *record) != shapeBoth {
			return cycleDial{}, errSocketProof
		}
	} else if record != nil || !d.baseline(ctx) {
		return cycleDial{}, errSocketProof
	}
	ready := sessionRecord{d.boot, c, sessionReady}
	started := sessionRecord{d.boot, c, sessionSocketStarted}
	finished := sessionRecord{d.boot, c, sessionSocketFinished}
	// Write ahead of even the socket open. If receipt persistence is uncertain,
	// use the same stop signal as an uncertain close; never release the guard.
	if e := d.session.replace(&ready, &started); e != nil {
		return cycleDial{}, errSocketUncertain
	}
	receipt, e := proveSocket(ctx, d.open, c, src, index, d.clock)
	if errors.Is(e, errSocketUncertain) {
		return cycleDial{}, e
	}
	// proveSocket guarantees no returned FD or a successful close on all
	// non-uncertain exits. This is NOT evidence of queued packet drain.
	if x := d.session.replace(&started, &finished); x != nil {
		return cycleDial{}, errSocketUncertain
	}
	return receipt, e
}
func (d lockedDriver) baseline(ctx context.Context) bool {
	boot, e := d.Run(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	return e == nil && validRead(NativeRead{true, boot}) && strings.TrimSpace(boot) == d.boot && cycleReadOK(ctx, d, "ip", nativeBaseline, "-6", "rule", "show")
}
func controllerAbsent(root string) bool {
	// Names are the existing control.DefaultJournal and runtime.DefaultPath
	// basenames. The future live gate must keep these paths synchronized.
	for _, name := range []string{"transaction.json", "committed.json"} {
		if _, e := os.Lstat(filepath.Join(root, name)); !errors.Is(e, os.ErrNotExist) {
			return false
		}
	}
	return true
}
func runLockedCycle(ctx context.Context, root, iface, endpoint string, p rulePort, open socketOpen, clock func() time.Time) (out BoundTCP, err error) {
	c, ok := makeCycleCell(iface, endpoint)
	if !ok || p == nil || open == nil || clock == nil || ctx.Err() != nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return out, errCycleIncomplete
	}
	journal := ruleFile{root}
	if !journal.private() {
		return out, errCycleIncomplete
	}
	lock, e := runlock.Acquire(filepath.Join(root, "locks", "control.lock"))
	if e != nil {
		return out, e
	}
	defer func() {
		if e := lock.Release(); e != nil {
			out = BoundTCP{}
			err = errors.Join(err, e)
		}
	}()
	session := sessionFile{root}
	saved, e := session.load()
	if e != nil || saved != nil {
		return out, errCycleUncertain
	}
	pending, e := journal.load()
	if e != nil || pending != nil || !controllerAbsent(root) {
		return out, errCycleUncertain
	}
	raw, e := p.Run(ctx, "cat", "/proc/sys/kernel/random/boot_id")
	boot := strings.TrimSpace(raw)
	if e != nil || !validRead(NativeRead{true, raw}) || !validBootID(boot) {
		return out, errCycleIncomplete
	}
	d := lockedDriver{p, journal, session, boot, c, open, clock}
	if !d.baseline(ctx) {
		return out, errCycleIncomplete
	}
	// This marker exists before any rule stage or socket open, even WAN.
	// Acquire refuses all subsequent controller/measurement entries if it
	// remains. Never clear an inherited marker automatically.
	if e = lock.BeginMeasurement(); e != nil {
		return out, errCycleUncertain
	}
	ready := sessionRecord{boot, c, sessionReady}
	if e = session.replace(nil, &ready); e != nil {
		return out, errCycleUncertain
	}
	out, err = runCycle(ctx, d, iface, endpoint, clock)
	if errors.Is(err, errCycleUncertain) {
		return BoundTCP{}, err
	}
	verify, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	pending, e = journal.load()
	if e != nil || pending != nil || !controllerAbsent(root) || !d.baseline(verify) {
		return BoundTCP{}, errCycleUncertain
	}
	saved, e = session.load()
	if e != nil || saved == nil || saved.boot != boot || saved.cell != c || saved.phase == sessionSocketStarted {
		return BoundTCP{}, errCycleUncertain
	}
	if e = session.replace(saved, nil); e != nil {
		return BoundTCP{}, errCycleUncertain
	}
	if e = lock.EndMeasurement(); e != nil {
		return BoundTCP{}, errCycleUncertain
	}
	return out, err
}
