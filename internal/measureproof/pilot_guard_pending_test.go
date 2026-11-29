package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type guardInspectionFake struct {
	*pilotFake
	snapshot guardPendingSnapshot
	query guardPendingQuery
	calls int
	onRead func(int, *guardInspectionFake) error
}

func (p *guardInspectionFake) readGuardPending(_ context.Context, q guardPendingQuery) (guardPendingSnapshot, error) {
	p.calls++
	if q != p.query {
		return guardPendingSnapshot{}, errRuleOwnership
	}
	if p.onRead != nil {
		if e := p.onRead(p.calls, p); e != nil {
			return guardPendingSnapshot{}, e
		}
	}
	return p.snapshot, nil
}

func guardInspectionFixture(t *testing.T, phase guardJournalPhase, shape pilotShape, guard guardObservedShape) (guardJournalFile, guardJournalRecord, *guardInspectionFake, string) {
	t.Helper()
	f, r := guardJournalFixture(t)
	if err := f.replaceGuard(nil, r); err != nil {
		t.Fatal(err)
	}
	for r.phase < phase {
		next := r
		next.phase++
		if err := f.replaceGuard(&r, next); err != nil {
			t.Fatal(err)
		}
		r = next
	}
	path := filepath.Join(f.dir, "locks", "control.lock")
	// Acquisition must refuse pending ownership even without a marker,
	// but creates the lock file in this isolated test directory.
	if l, e := runlock.Acquire(path); !errors.Is(e, runlock.ErrMeasurementPending) {
		if l != nil { _ = l.Release() }
		t.Fatal(e)
	}
	if e := os.WriteFile(path+".measurement", []byte("nexus-measurement-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	o := guardObserved(r, shape, guard)
	o.marker, o.boot, o.rpdb = "", "", pilotUnknown
	p := &guardInspectionFake{
		pilotFake: &pilotFake{boot: r.scope.boot, shape: shape, blocked: true},
		snapshot: guardPendingSnapshot{o, [32]byte{4}},
		query: guardPendingQuery{r.scope.local, r.scope.target, r.scope.index, r.hook, r.position},
	}
	return f, r, p, path
}

func TestGuardPendingPersistentInspection(t *testing.T) {
	for _, tc := range []struct {
		name string
		phase guardJournalPhase
		shape pilotShape
		guard guardObservedShape
		want guardPendingClass
	}{
		{"adding_absent",guardAdding,pilotActive,guardShapeAbsent,guardPendingAddUncertain},
		{"adding_present",guardAdding,pilotActive,guardShapeExact,guardPendingAddUncertain},
		{"owned",guardOwned,pilotActive,guardShapeExact,guardPendingOwnedObserved},
		{"possible",guardConnectPossible,pilotActive,guardShapeExact,guardPendingConnect},
		{"deleting_before",guardConnectDeleting,pilotActive,guardShapeExact,guardPendingDelete},
		{"deleting_after",guardConnectDeleting,pilotGuardPair,guardShapeExact,guardPendingDelete},
		{"retained",guardRetained,pilotGuardPair,guardShapeExact,guardPendingRetained},
		{"wrong_shape",guardRetained,pilotActive,guardShapeExact,guardPendingMismatch},
	} {
		t.Run(tc.name,func(t *testing.T){
			f,r,p,path:=guardInspectionFixture(t,tc.phase,tc.shape,tc.guard)
			ctx:=context.Background()
			before,e:=os.ReadFile(f.path());if e!=nil{t.Fatal(e)}
			got,e:=inspectGuardPending(ctx,f.dir,p)
			if e!=nil||got!=(guardPendingInspection{tc.want,tc.phase})||p.calls!=2||len(p.ops)!=0{t.Fatal(got,e,p.calls,p.ops)}
			after,e:=os.ReadFile(f.path());if e!=nil||string(before)!=string(after){t.Fatal(e)}
			if _,e:=inspectPilotPending(ctx,f.dir,p);e==nil{t.Fatal("legacy inspector accepted v3")}
			if e:=os.Remove(path+".measurement");e!=nil{t.Fatal(e)}
			got,e=inspectGuardPending(ctx,f.dir,p)
			if e!=nil||got!=(guardPendingInspection{guardPendingOrphan,r.phase}){t.Fatal(got,e)}
			if l,e:=runlock.Acquire(path);!errors.Is(e,runlock.ErrMeasurementPending){if l!=nil{_ = l.Release()};t.Fatal(e)}
		})
	}
}

func TestGuardPendingPersistentDriftAndRefusal(t *testing.T) {
	for _,kind:=range []string{"busy","missing_lock","bad_marker","conflict","legacy","corrupt","symlink","cancel","reader_error","fingerprint","scope","rpdb","boot","marker_removed","marker_replaced","journal_changed","journal_replaced","conflict_appeared","incomplete","zero_fingerprint","spoof_marker","spoof_boot","spoof_rpdb","stable_boot_mismatch","stable_duplicate"}{
		t.Run(kind,func(t *testing.T){
			f,r,p,path:=guardInspectionFixture(t,guardOwned,pilotActive,guardShapeExact)
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			want:=guardPendingInvalid
			var busy *os.File
			switch kind{
			case "busy":
				var e error
				busy,e=os.Open(path);if e!=nil{t.Fatal(e)}
				defer busy.Close()
				if e=syscall.Flock(int(busy.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{t.Fatal(e)}
				defer syscall.Flock(int(busy.Fd()),syscall.LOCK_UN)
			case "missing_lock":
				if e:=os.Remove(path);e!=nil{t.Fatal(e)}
			case "bad_marker":
				if e:=os.WriteFile(path+".measurement",[]byte("bad"),0600);e!=nil{t.Fatal(e)}
			case "conflict":
				if e:=os.WriteFile((ruleFile{f.dir}).path(),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
				want=guardPendingConflict
			case "legacy":
				if e:=f.write(encodePilot(pilotRecord{r.scope.boot,r.scope.baseline,pilotLookupOwned}));e!=nil{t.Fatal(e)}
			case "corrupt":
				if e:=os.WriteFile(f.path(),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
			case "symlink":
				if e:=os.Remove(f.path());e!=nil{t.Fatal(e)}
				if e:=os.Symlink("missing",f.path());e!=nil{t.Fatal(e)}
			case "incomplete":p.snapshot.observation.complete=false
			case "zero_fingerprint":p.snapshot.fingerprint=[32]byte{}
			case "spoof_marker":p.snapshot.observation.marker=runlock.MarkerPresent
			case "spoof_boot":p.snapshot.observation.boot=r.scope.boot
			case "spoof_rpdb":p.snapshot.observation.rpdb=pilotActive
			case "stable_boot_mismatch":
				p.boot="12345678-1234-1234-1234-123456789abd";want=guardPendingMismatch
			case "stable_duplicate":
				p.snapshot.observation.matches=2;want=guardPendingMismatch
			default:
				p.onRead=func(n int,p *guardInspectionFake)error{
					if n!=2{return nil}
					switch kind{
					case "cancel":cancel()
					case "reader_error":return errRuleOwnership
					case "fingerprint":p.snapshot.fingerprint[0]++
					case "scope":p.snapshot.observation.index++
					case "rpdb":p.shape=pilotGuardPair
					case "boot":p.boot="12345678-1234-1234-1234-123456789abd"
					case "marker_removed":return os.Remove(path+".measurement")
					case "marker_replaced":
						return replaceInspectionFixtureFile(path+".measurement",[]byte("nexus-measurement-v1\n"))
					case "journal_changed":
						next:=r;next.phase=guardConnectPossible;return f.replaceGuard(&r,next)
					case "journal_replaced":
						return replaceInspectionFixtureFile(f.path(),[]byte(encodeGuardJournal(r)))
					case "conflict_appeared":return os.WriteFile((sessionFile{f.dir}).path(),[]byte("bad"),0600)
					}
					return nil
				}
			}
			got,e:=inspectGuardPending(ctx,f.dir,p)
			if got.class!=want||(e!=nil)!=(want==guardPendingInvalid)||len(p.ops)!=0{t.Fatal(got,e,want,p.ops)}
			if kind=="busy"&&!errors.Is(e,runlock.ErrBusy){t.Fatal(e)}
			if kind=="missing_lock"{if _,e:=os.Lstat(path);!errors.Is(e,os.ErrNotExist){t.Fatal("inspection created lock",e)}}
		})
	}
}

func replaceInspectionFixtureFile(path string, data []byte) error {
	// Rename an independently created inode even when bytes are identical.
	tmp:=path+".replacement"
	if e:=os.WriteFile(tmp,data,0600);e!=nil{return e}
	return os.Rename(tmp,path)
}
