package measureproof

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
	"sync"
	"sync/atomic"
)

type stagingGuardFake struct {
	r *envReader
	plan pilotGuardStagePlan
	stage pilotGuardStage
	ops []pilotGuardStage
	verify func() error
	onRead func()
	onChange func(pilotGuardStage) (bool,error)
}
func (f *stagingGuardFake) verifyGuardStageScope(ctx context.Context,s pilotEgressScope) error {
	if s!=f.plan.intent.scope || ctx.Err()!=nil{return errRuleOwnership}
	if f.verify!=nil{return f.verify()}
	return nil
}
func (f *stagingGuardFake) readGuardStage(ctx context.Context)(pilotGuardStageSnapshot,error){
	p,e:=capturePilotFirewall(ctx,f.r)
	if f.onRead != nil { f.onRead() }
	return pilotGuardStageSnapshot{p,f.r.reads["ip -6 rule show"],f.r.reads["cat /proc/sys/kernel/random/boot_id"],f.r.reads["ip -6 addr show dev wgc1"]},e
}
func (f *stagingGuardFake) changeGuardStage(_ context.Context,p pilotGuardStagePlan,next pilotGuardStage) error {
	f.ops=append(f.ops,next)
	if p!=f.plan||!pilotGuardStageAdjacent(f.stage,next){return errRuleOwnership}
	apply:=true
	var err error
	if f.onChange!=nil{apply,err=f.onChange(next)}
	if !apply{return err}
	chain:=p.chain
	body,jump:="",""
	if next>=pilotStagePopulated{body="-A "+chain+" -j DROP\n"}
	if next==pilotStageAttached{jump=p.jump+"\n"}
	f.r.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(chain,body,jump,"","")
	f.stage=next
	return err
}

type stagingGuardJournalFault struct{
	guardJournalFile
	phase guardJournalPhase
	persist bool
}
func (j stagingGuardJournalFault) replaceGuard(old *guardJournalRecord,next guardJournalRecord)error{
	if next.phase!=j.phase{return j.guardJournalFile.replaceGuard(old,next)}
	if j.persist{if e:=j.guardJournalFile.replaceGuard(old,next);e!=nil{return e}}
	return errors.New("uncertain journal")
}

func stagingGuardFixture(t *testing.T)(guardJournalFile,pilotGuardStagePlan,[32]byte,*stagingGuardFake){
	t.Helper()
	j, r:=guardJournalFixture(t)
	r.scope.index=17
	r.scope.local=netip.MustParseAddrPort("[2001:db8::2]:49152")
	reader:=pilotGuardPolicyFixture(pilotActive,false)
	reader.reads["cat /proc/sys/kernel/random/boot_id"]=r.scope.boot+"\n"
	raw:=reader.reads["ip6tables -t filter -S"]
	p,e:=preparePilotGuardStageWith(r.scope,raw,bytes.NewReader(append([]byte{1},make([]byte,11)...)))
	if e!=nil{t.Fatal(e)}
	f:=&stagingGuardFake{r:reader,plan:p,stage:pilotStageAbsent}
	s,e:=f.readGuardStage(context.Background())
	if e!=nil{t.Fatal(e)}
	state,v,e:=derivePilotGuardStagePolicy(p,s)
	if e!=nil||state!=pilotStageAbsent{t.Fatal(e,state)}
	return j,p,v.baseline,f
}

func TestStagePilotGuardDurableOrder(t *testing.T){
	j,p,baseline,f:=stagingGuardFixture(t)
	f.onChange=func(next pilotGuardStage)(bool,error){
		r,e:=j.loadGuard()
		if e!=nil||r==nil||*r!=p.intent{t.Fatal("mutation before exact intent",next,e)}
		return true,nil
	}
	if e:=stagePilotGuard(context.Background(),p,baseline,j,f);e!=nil{t.Fatal(e)}
	r,e:=j.loadGuard()
	want:=p.intent;want.phase=guardOwned
	if e!=nil||r==nil||*r!=want||len(f.ops)!=3{t.Fatal(r,e,f.ops)}
	for i,op:=range f.ops{if op!=pilotStageCreated+pilotGuardStage(i){t.Fatal(f.ops)}}
	if e:=stagePilotGuard(context.Background(),p,baseline,j,f);e==nil||len(f.ops)!=3{t.Fatal("replayed",e)}
}

func TestStagePilotGuardUncertainOperations(t *testing.T){
	for next:=pilotStageCreated;next<=pilotStageAttached;next++{
		for _, apply:=range []bool{false,true}{
			j,p,baseline,f:=stagingGuardFixture(t)
			f.onChange=func(op pilotGuardStage)(bool,error){
				if op==next{return apply,errors.New("uncertain mutation")}
				return true,nil
			}
			if e:=stagePilotGuard(context.Background(),p,baseline,j,f);e==nil{t.Fatal("accepted uncertain op",next,apply)}
			r,e:=j.loadGuard()
			n:=int(next-pilotStageAbsent)
			if e!=nil||r==nil||*r!=p.intent||len(f.ops)!=n{t.Fatal(r,e,f.ops)}
			if e:=stagePilotGuard(context.Background(),p,baseline,j,f);e==nil||len(f.ops)!=n{t.Fatal("replayed after uncertainty")}
		}
	}
}

func TestStagePilotGuardUncertainJournal(t *testing.T){
	for _, phase:=range []guardJournalPhase{guardAdding,guardOwned}{
		for _, persist:=range []bool{false,true}{
			j,p,baseline,f:=stagingGuardFixture(t)
			fault:=stagingGuardJournalFault{j,phase,persist}
			if e:=stagePilotGuard(context.Background(),p,baseline,fault,f);e==nil{t.Fatal("accepted uncertain write")}
			n:=0;if phase==guardOwned{n=3}
			if len(f.ops)!=n{t.Fatal(phase,persist,f.ops)}
			r,e:=j.loadGuard()
			if phase==guardAdding&&!persist{
				if e==nil{t.Fatal("legacy replaced")}
				copied:=p
				if e:=stagePilotGuard(context.Background(),copied,baseline,j,f);e==nil||len(f.ops)!=0{t.Fatal("retried unpersisted intent",e)}
				continue
			}
			want:=p.intent
			if phase==guardOwned&&persist{want.phase=guardOwned}
			if e!=nil||r==nil||*r!=want{t.Fatal(r,e,want)}
		}
	}
}

func TestStagePilotGuardRefusesPolicyDrift(t *testing.T){
	for _, kind:=range []string{"wrong_baseline","scope_failure","nonfilter_drift","rpdb_drift","boot_drift","interface_drift","no_effect","cancel"}{
		t.Run(kind,func(t *testing.T){
			j,p,baseline,f:=stagingGuardFixture(t)
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			if kind=="wrong_baseline"{baseline[0]++}
			if kind=="scope_failure"{f.verify=func()error{return errRuleOwnership}}
			f.onChange=func(op pilotGuardStage)(bool,error){
				switch kind{
				case "nonfilter_drift":f.r.reads["ip6tables -t nat -S"]+="-A OUTPUT -j DROP\n"
				case "rpdb_drift":f.r.reads["ip -6 rule show"]+="999: from all lookup foreign\n"
				case "boot_drift":f.r.reads["cat /proc/sys/kernel/random/boot_id"]="12345678-1234-1234-1234-123456789abd\n"
				case "interface_drift":f.r.reads["ip -6 addr show dev wgc1"]=strings.Replace(f.r.reads["ip -6 addr show dev wgc1"],"17:","18:",1)
				case "no_effect":return false,nil
				case "cancel":cancel()
				}
				return true,nil
			}
			if e:=stagePilotGuard(ctx,p,baseline,j,f);e==nil{t.Fatal("admitted drift")}
			n:=1;if kind=="wrong_baseline"||kind=="scope_failure"{n=0}
			if len(f.ops)!=n{t.Fatal(f.ops)}
			if n==1{r,e:=j.loadGuard();if e!=nil||r==nil||*r!=p.intent{t.Fatal(r,e)}}
		})
	}
}

func TestStagePilotGuardOneShotConcurrentCopies(t *testing.T) {
	j,p,baseline,f:=stagingGuardFixture(t)
	var calls atomic.Int32
	f.verify=func()error{calls.Add(1);return errRuleOwnership}
	var wg sync.WaitGroup
	for i:=0;i<16;i++{
		copyOfPlan:=p
		wg.Add(1)
		go func(){
			defer wg.Done()
			if e:=stagePilotGuard(context.Background(),copyOfPlan,baseline,j,f);e==nil{t.Error("accepted failed proof")}
		}()
	}
	wg.Wait()
	if calls.Load()!=1||len(f.ops)!=0{t.Fatal(calls.Load(),f.ops)}
}

func TestStagePilotGuardTemporalAndJournalBoundaries(t *testing.T){
	for _,kind:=range []string{"legacy_drift","intent_drift","slow_scope","slow_read","clock_reverse","late_cancel","slow_final_journal"}{
		t.Run(kind,func(t *testing.T){
			j,p,baseline,f:=stagingGuardFixture(t)
			now:=time.Unix(100,0)
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			reads:=0
			wrapper:=&stagingGuardTimedJournal{guardJournalFile:j}
			f.verify=func()error{
				if kind=="slow_scope"{now=now.Add(MaxEnvironmentAge+time.Second)}
				return nil
			}
			f.onRead=func(){
				reads++
				switch kind{
				case "legacy_drift":
					if reads==1{if e:=j.write("changed legacy");e!=nil{t.Fatal(e)}}
				case "intent_drift":
					if reads==2{if e:=j.write("changed intent");e!=nil{t.Fatal(e)}}
				case "slow_read":now=now.Add(MaxEnvironmentAge+time.Second)
				case "clock_reverse":now=now.Add(-time.Second)
				case "late_cancel":cancel()
				case "slow_final_journal":
					if reads==2{wrapper.afterGuardLoad=func(){now=now.Add(MaxEnvironmentAge+time.Second)}}
				}
			}
			if e:=stagePilotGuardWithClock(ctx,p,baseline,wrapper,f,func()time.Time{return now});e==nil||len(f.ops)!=0{t.Fatal(kind,e,f.ops)}
		})
	}
}

type stagingGuardTimedJournal struct {
	guardJournalFile
	afterGuardLoad func()
}
func (j *stagingGuardTimedJournal) loadGuard()(*guardJournalRecord,error){
	r,e:=j.guardJournalFile.loadGuard()
	if j.afterGuardLoad!=nil{j.afterGuardLoad()}
	return r,e
}
