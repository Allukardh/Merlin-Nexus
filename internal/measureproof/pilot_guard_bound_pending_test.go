package measureproof

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func boundInspectionFixture(t *testing.T, phase guardJournalPhase, shape pilotShape, guard bool) (boundGuardJournalFile, boundGuardJournalRecord, *envReader, string) {
	t.Helper()
	f,_,_,_,_,r := boundGuardFixture(t)
	if e:=f.replaceBoundGuard(nil,r);e!=nil{t.Fatal(e)}
	for r.guard.phase<phase{
		next:=r;next.guard.phase++
		if e:=f.replaceBoundGuard(&r,next);e!=nil{t.Fatal(e)}
		r=next
	}
	path:=filepath.Join(f.dir,"locks","control.lock")
	if l,e:=runlock.Acquire(path);!errors.Is(e,runlock.ErrMeasurementPending){
		if l!=nil{_ = l.Release()};t.Fatal(e)
	}
	if e:=os.WriteFile(path+".measurement",[]byte("nexus-measurement-v1\n"),0600);e!=nil{t.Fatal(e)}
	return f,r,pilotInvariantFixture(shape,guard),path
}

func TestBoundGuardPendingIndependentInspection(t *testing.T){
	for _,tc:=range []struct{
		name string
		phase guardJournalPhase
		shape pilotShape
		guard bool
		want guardPendingClass
	}{
		{"adding_absent",guardAdding,pilotActive,false,guardPendingAddUncertain},
		{"adding_exact",guardAdding,pilotActive,true,guardPendingAddUncertain},
		{"owned",guardOwned,pilotActive,true,guardPendingOwnedObserved},
		{"possible",guardConnectPossible,pilotActive,true,guardPendingConnect},
		{"deleting_before",guardConnectDeleting,pilotActive,true,guardPendingDelete},
		{"deleting_after",guardConnectDeleting,pilotGuardPair,true,guardPendingDelete},
		{"retained",guardRetained,pilotGuardPair,true,guardPendingRetained},
		{"wrong_shape",guardRetained,pilotActive,true,guardPendingMismatch},
		{"missing_guard",guardOwned,pilotActive,false,guardPendingMismatch},
	}{
		t.Run(tc.name,func(t *testing.T){
			f,r,reader,path:=boundInspectionFixture(t,tc.phase,tc.shape,tc.guard)
			before,e:=os.ReadFile(f.path());if e!=nil{t.Fatal(e)}
			got,e:=inspectBoundGuardPending(context.Background(),f.dir,reader,nativeClock(time.Unix(1000,0)))
			if e!=nil||got!=(guardPendingInspection{tc.want,tc.phase}){t.Fatal(got,e)}
			after,e:=os.ReadFile(f.path());if e!=nil||string(before)!=string(after){t.Fatal("journal changed",e)}
			n:=0
			for _,call:=range reader.calls{
				if strings.Contains(call," route get ")||strings.Contains(call,"private-key")||strings.Contains(call," dump"){t.Fatal("unexpected command",call)}
				if call=="wg show wgc1 endpoints"{n++}
			}
			if n!=2{t.Fatal("not exactly two independent captures",n)}
			if e:=os.Remove(path+".measurement");e!=nil{t.Fatal(e)}
			got,e=inspectBoundGuardPending(context.Background(),f.dir,reader,nativeClock(time.Unix(1001,0)))
			if e!=nil||got!=(guardPendingInspection{guardPendingOrphan,r.guard.phase}){t.Fatal(got,e)}
		})
	}
}

type boundInspectionReader struct {
	*envReader
	key string
	n int
	onRead func(int) error
}
func (r *boundInspectionReader) Run(ctx context.Context,name string,args ...string)(string,error){
	s,e:=r.envReader.Run(ctx,name,args...)
	if e==nil&&name+" "+strings.Join(args," ")==r.key{
		r.n++
		if e:=r.onRead(r.n);e!=nil{return "",e}
	}
	return s,e
}

func TestBoundGuardPendingRefusesDriftAndConflicts(t *testing.T){
	for _,kind:=range []string{"busy","missing_lock","bad_marker","conflict","legacy","v3","corrupt","symlink","cancel","partial","duplicate","different_token","stable_endpoint","stable_source","stable_boot","marker_removed","marker_replaced","journal_changed","journal_replaced","conflict_appeared","reader_error","endpoint_drift","late_clock"}{
		t.Run(kind,func(t *testing.T){
			f,r,reader,path:=boundInspectionFixture(t,guardOwned,pilotActive,true)
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			var port EnvironmentReader=reader
			now:=time.Unix(1000,0)
			clock:=func()time.Time{v:=now;now=now.Add(time.Millisecond);return v}
			want:=guardPendingInvalid
			switch kind{
			case "busy":
				l,e:=os.Open(path);if e!=nil{t.Fatal(e)};defer l.Close()
				if e=syscall.Flock(int(l.Fd()),syscall.LOCK_EX|syscall.LOCK_NB);e!=nil{t.Fatal(e)}
				defer syscall.Flock(int(l.Fd()),syscall.LOCK_UN)
			case "missing_lock":if e:=os.Remove(path);e!=nil{t.Fatal(e)}
			case "bad_marker":if e:=os.WriteFile(path+".measurement",[]byte("bad"),0600);e!=nil{t.Fatal(e)}
			case "conflict":
				if e:=os.WriteFile((ruleFile{f.dir}).path(),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
				want=guardPendingConflict
			case "legacy":if e:=f.write(encodePilot(pilotRecord{r.guard.scope.boot,r.guard.scope.baseline,pilotLookupOwned}));e!=nil{t.Fatal(e)}
			case "v3":if e:=f.write(encodeGuardJournal(r.guard));e!=nil{t.Fatal(e)}
			case "corrupt":if e:=os.WriteFile(f.path(),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
			case "symlink":
				if e:=os.Remove(f.path());e!=nil{t.Fatal(e)}
				if e:=os.Symlink("missing",f.path());e!=nil{t.Fatal(e)}
			case "partial":reader.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(fixturePilotGuardChain,"","","","")
			case "duplicate":reader.reads["ip6tables -t filter -S"]+=fixturePilotGuardJump(fixturePilotGuardChain)
			case "different_token":
				reader.reads["ip6tables -t filter -S"]=strings.ReplaceAll(reader.reads["ip6tables -t filter -S"],fixturePilotGuardChain,"NXG_020000000000000000000000")
				want=guardPendingMismatch
			case "stable_endpoint":
				key:="wg show wgc1 endpoints";reader.reads[key]=strings.Fields(reader.reads[key])[0]+"\t192.0.2.123:51820";want=guardPendingMismatch
			case "stable_source":
				key:="ip -6 addr show dev wgc1";reader.reads[key]=strings.Replace(reader.reads[key],"2001:db8::2/64","2001:db8::3/64",1);want=guardPendingMismatch
			case "stable_boot":
				reader.reads["cat /proc/sys/kernel/random/boot_id"]="12345678-1234-1234-1234-123456789abd\n";want=guardPendingMismatch
			case "endpoint_drift":port=&changingPilotReader{envReader:reader,key:"wg show wgc1 endpoints"}
			default:
				port=&boundInspectionReader{envReader:reader,key:"wg show wgc1 endpoints",onRead:func(n int)error{
					if n!=2{return nil}
					switch kind{
					case "cancel":cancel()
					case "marker_removed":return os.Remove(path+".measurement")
					case "marker_replaced":return replaceInspectionFixtureFile(path+".measurement",[]byte("nexus-measurement-v1\n"))
					case "journal_changed":next:=r;next.guard.phase=guardConnectPossible;return f.replaceBoundGuard(&r,next)
					case "journal_replaced":return replaceInspectionFixtureFile(f.path(),[]byte(encodeBoundGuardJournal(r)))
					case "conflict_appeared":return os.WriteFile((sessionFile{f.dir}).path(),[]byte("bad"),0600)
					case "reader_error":return errRuleOwnership
					case "late_clock":now=now.Add(MaxCaptureSpan+time.Second)
					}
					return nil
				}}
			}
			got,e:=inspectBoundGuardPending(ctx,f.dir,port,clock)
			if got.class!=want||(e!=nil)!=(want==guardPendingInvalid){t.Fatal(kind,got,e,want)}
			if kind=="busy"&&!errors.Is(e,runlock.ErrBusy){t.Fatal(e)}
			if kind=="missing_lock"{if _,e:=os.Lstat(path);!errors.Is(e,os.ErrNotExist){t.Fatal("inspection created lock",e)}}
		})
	}
}
