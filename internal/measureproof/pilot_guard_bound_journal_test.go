package measureproof

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func boundGuardFixture(t *testing.T) (boundGuardJournalFile, pilotGuardStagePlan, pilotGuardBaselinePair, pilotGuardInvariant, time.Time, boundGuardJournalRecord) {
	t.Helper()
	ctx := context.Background()
	at := time.Unix(1000,0)
	before, e := observePilotGuardBaselinePair(ctx,pilotInvariantFixture(pilotBaseline,false),nativeClock(at))
	if e != nil { t.Fatal(e) }
	reader := pilotInvariantFixture(pilotActive,false)
	active,e := observePilotGuardInvariant(ctx,reader,nativeClock(at.Add(time.Second)))
	if e != nil { t.Fatal(e) }
	scope := pilotEgressScope{before.invariant.boot,before.audit.digest,before.invariant.index,
		netip.AddrPortFrom(before.invariant.source,49152),containmentCells(containmentPilot)[0].target}
	p,e := preparePilotGuardStageWith(scope,reader.reads["ip6tables -t filter -S"],bytes.NewReader(append([]byte{1},make([]byte,11)...)))
	if e != nil { t.Fatal(e) }
	now := at.Add(2*time.Second)
	r,e := bindGuardJournal(p,before,active,now)
	if e != nil { t.Fatal(e) }
	f,_,_ := pilotLedgerFixture(t)
	legacy := pilotRecord{scope.boot,scope.baseline,pilotBegin}
	if e=f.replace(nil,&legacy); e!=nil{t.Fatal(e)}
	for legacy.phase!=pilotLookupOwned{if e=advancePilot(f,&legacy);e!=nil{t.Fatal(e)}}
	return boundGuardJournalFile{f},p,before,active,now,r
}

func TestBoundGuardJournalObservedBinding(t *testing.T) {
	_,p,before,active,now,r := boundGuardFixture(t)
	if r.guard!=p.intent||r.invariant!=before.invariant.baseline||r.guard.scope.baseline!=before.audit.digest||
		active.source!=netip.MustParseAddr("2001:db8::2")||active.index!=17{t.Fatal("missing independent identity")}
	for _, change:=range []func(*pilotGuardBaselinePair,*pilotGuardInvariant){
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){b.audit.digest[0]++},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){b.audit.at=b.audit.at.Add(time.Millisecond)},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){b.invariant.rpdb=pilotActive},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.rpdb=pilotGuardPair},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.baseline[0]++},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.current=b.invariant.current},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.boot="12345678-1234-1234-1234-123456789abd"},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.index++},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.source=netip.MustParseAddr("2001:db8::3")},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.guard.filter[0]++},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.guard.state=pilotGuardChainExact},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.guard.token[0]++},
		func(b *pilotGuardBaselinePair,a *pilotGuardInvariant){a.at=b.invariant.at.Add(-time.Second)},
	}{
		b,a:=before,active;change(&b,&a)
		if got,e:=bindGuardJournal(p,b,a,now);e==nil||got!=(boundGuardJournalRecord{}){t.Fatal("invalid binding accepted")}
	}
	for _, at := range []time.Time{{},active.at.Add(-time.Millisecond),before.audit.at.Add(MaxEnvironmentAge+time.Millisecond)} {
		if got,e:=bindGuardJournal(p,before,active,at);e==nil||got!=(boundGuardJournalRecord{}){t.Fatal("stale binding")}
	}
	p.attempt.Store(true)
	if _,e:=bindGuardJournal(p,before,active,now);e==nil{t.Fatal("consumed plan")}
}

func TestBoundGuardJournalCanonicalAndTransitions(t *testing.T) {
	f,_,_,_,_,r:=boundGuardFixture(t)
	for phase:=guardAdding;phase<=guardRetained;phase++ {
		v:=r;v.guard.phase=phase
		raw:=encodeBoundGuardJournal(v)
		got,e:=decodeBoundGuardJournal(raw)
		if e!=nil||got==nil||*got!=v||len(raw)>boundGuardJournalMax{t.Fatal(e)}
		for _,bad:=range []string{raw+"x",strings.Replace(raw,"v4","v3",1),
			strings.Replace(raw,":49152",":0",1),
			boundGuardJournalHeader+strings.Repeat("0",64)+"\n"+strings.SplitN(raw,"\n",3)[2],
			raw+strings.Repeat("x",513),encodeGuardJournal(v.guard)}{
			if _,e:=decodeBoundGuardJournal(bad);e==nil{t.Fatal("noncanonical accepted")}
		}
		if _,e:=decodeGuardJournal(raw);e==nil{t.Fatal("V3 accepted V4")}
		if _,e:=decodePilot(raw);e==nil{t.Fatal("legacy accepted V4")}
	}
	bad:=r;bad.guard.scope.baseline[0]++
	if f.replaceBoundGuard(nil,bad)==nil{t.Fatal("wrong historical record")}
	bad=r;bad.invariant=bad.guard.scope.baseline
	if f.replaceBoundGuard(nil,bad)==nil{t.Fatal("substituted invariant")}
	bad=r;bad.guard.phase=guardOwned
	if f.replaceBoundGuard(nil,bad)==nil{t.Fatal("skipped intent")}
	if e:=f.replaceBoundGuard(nil,r);e!=nil{t.Fatal(e)}
	if f.replaceBoundGuard(nil,r)==nil{t.Fatal("restarted intent")}
	for r.guard.phase<guardRetained{
		next:=r;next.guard.phase++
		bad:=next;bad.invariant[0]++
		if f.replaceBoundGuard(&r,bad)==nil{t.Fatal("changed invariant")}
		bad=next;bad.guard.token[0]++
		if f.replaceBoundGuard(&r,bad)==nil{t.Fatal("changed token")}
		if e:=f.replaceBoundGuard(&r,next);e!=nil{t.Fatal(e)}
		if f.replaceBoundGuard(&r,next)==nil{t.Fatal("stale expected record")}
		r=next
	}
	got,e:=f.loadBoundGuard()
	if e!=nil||got==nil||*got!=r||f.replaceBoundGuard(&r,r)==nil{t.Fatal("retained state",e)}
	if _,e:=f.pilotFile.load();e==nil{t.Fatal("legacy loaded V4")}
	legacy:=guardJournalFile{f.pilotFile}
	if _,e:=legacy.loadGuard();e==nil||legacy.replaceGuard(nil,r.guard)==nil{t.Fatal("V3 loaded or overwrote V4")}
	if l,e:=runlock.Acquire(filepath.Join(f.dir,"locks","control.lock"));!errors.Is(e,runlock.ErrMeasurementPending){
		if l!=nil{_ = l.Release()};t.Fatal("orphan V4 allowed acquisition",e)
	}
	if e:=os.WriteFile(f.path(),[]byte("bad"),0600);e!=nil{t.Fatal(e)}
	if _,e:=f.loadBoundGuard();e==nil{t.Fatal("corrupt record")}
}

func TestBoundGuardJournalNoV3UpgradeAndUncertainWrites(t *testing.T){
	f,_,_,_,_,r:=boundGuardFixture(t)
	legacy:=guardJournalFile{f.pilotFile}
	if e:=legacy.replaceGuard(nil,r.guard);e!=nil{t.Fatal(e)}
	if f.replaceBoundGuard(nil,r)==nil{t.Fatal("adopted V3")}
	for _,phase:=range []guardJournalPhase{guardAdding,guardOwned}{
		for _,persist:=range []bool{false,true}{
			f,_,_,_,_,r=boundGuardFixture(t)
			var old *boundGuardJournalRecord
			if phase==guardOwned{
				if e:=f.replaceBoundGuard(nil,r);e!=nil{t.Fatal(e)}
				prior:=r;old=&prior;r.guard.phase=guardOwned
			}
			injected:=errors.New("uncertain write")
			e:=f.replaceBoundGuardWith(old,r,func(raw string)error{
				if persist{if e:=f.write(raw);e!=nil{t.Fatal(e)}}
				return injected
			})
			if !errors.Is(e,injected){t.Fatal(e)}
			got,e:=f.loadBoundGuard()
			switch {
			case persist:
				if e!=nil||got==nil||*got!=r{t.Fatal(e)}
			case old!=nil:
				if e!=nil||got==nil||*got!=*old{t.Fatal(e)}
			default:
				v,le:=f.pilotFile.load()
				if e==nil||le!=nil||v==nil||v.phase!=pilotLookupOwned{t.Fatal("uncertain legacy",e,le)}
			}
			if l,e:=runlock.Acquire(filepath.Join(f.dir,"locks","control.lock"));!errors.Is(e,runlock.ErrMeasurementPending){
				if l!=nil{_ = l.Release()};t.Fatal("uncertain record not excluded",e)
			}
		}
	}
}
