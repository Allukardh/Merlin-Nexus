package measureproof

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type boundStageFake struct {
	*envReader
	plan pilotGuardStagePlan
	stage pilotGuardStage
	ops []pilotGuardStage
	verify func() error
	onChange func(pilotGuardStage)(bool,error)
}

func (f *boundStageFake) verifyGuardStageScope(ctx context.Context,s pilotEgressScope)error{
	if ctx.Err()!=nil||s!=f.plan.intent.scope{return errRuleOwnership}
	if f.verify!=nil{return f.verify()}
	return nil
}

func (f *boundStageFake) changeGuardStage(_ context.Context,p pilotGuardStagePlan,next pilotGuardStage)error{
	f.ops=append(f.ops,next)
	if p!=f.plan||!pilotGuardStageAdjacent(f.stage,next){return errRuleOwnership}
	apply:=true
	var e error
	if f.onChange!=nil{apply,e=f.onChange(next)}
	if !apply{return e}
	body,jump:="",""
	if next>=pilotStagePopulated{body="-A "+p.chain+" -j DROP\n"}
	if next==pilotStageAttached{jump=p.jump+"\n"}
	f.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(p.chain,body,jump,"","")
	f.stage=next
	return e
}

func boundStageFixture(t *testing.T)(boundGuardJournalFile,pilotGuardStagePlan,pilotGuardBaselinePair,time.Time,boundGuardJournalRecord,*boundStageFake){
	t.Helper()
	j,p,b,_,now,r:=boundGuardFixture(t)
	f:=&boundStageFake{envReader:pilotInvariantFixture(pilotActive,false),plan:p,stage:pilotStageAbsent}
	return j,p,b,now,r,f
}

func TestBoundStageIndependentInvariantAndDurableOrder(t *testing.T){
	j,p,b,now,r,f:=boundStageFixture(t)
	f.onChange=func(next pilotGuardStage)(bool,error){
		got,e:=j.loadBoundGuard()
		if e!=nil||got==nil||*got!=r{t.Fatal("operation before exact V4 intent",next,e)}
		return true,nil
	}
	if e:=stageBoundPilotGuard(context.Background(),p,b,j,f,nativeClock(now));e!=nil{t.Fatal(e)}
	want:=r;want.guard.phase=guardOwned
	got,e:=j.loadBoundGuard()
	if e!=nil||got==nil||*got!=want||len(f.ops)!=3{t.Fatal(e,f.ops)}
	for i,v:=range f.ops{if v!=pilotStageCreated+pilotGuardStage(i){t.Fatal(f.ops)}}
	for _,call:=range f.calls{
		if strings.Contains(call," route get ")||strings.Contains(call,"private-key")||strings.Contains(call," dump"){t.Fatal("unexpected command",call)}
	}
	// Same latch prohibits replay through either coordinator.
	if e:=stageBoundPilotGuard(context.Background(),p,b,j,f,nativeClock(now));e==nil||len(f.ops)!=3{t.Fatal("replayed")}
}

func TestBoundStageUncertainMutationAndInvariantDrift(t *testing.T){
	for _,kind:=range []string{"error_before","error_after","no_effect","endpoint","allowed_ips","ipv4","raw","foreign","cancel"}{
		for next:=pilotStageCreated;next<=pilotStageAttached;next++{
			t.Run(kind+"/"+string(rune('0'+next)),func(t *testing.T){
				j,p,b,now,r,f:=boundStageFixture(t)
				ctx,cancel:=context.WithCancel(context.Background());defer cancel()
				f.onChange=func(op pilotGuardStage)(bool,error){
					if op!=next{return true,nil}
					switch kind{
					case "error_before":return false,errors.New("uncertain")
					case "error_after":return true,errors.New("uncertain")
					case "no_effect":return false,nil
					case "endpoint":
						key:="wg show wgc1 endpoints";f.reads[key]=strings.Fields(f.reads[key])[0]+"\t192.0.2.123:51820"
					case "allowed_ips":key:="wg show wgc1 allowed-ips";f.reads[key]=strings.Replace(f.reads[key],"0.0.0.0/0","192.0.2.0/24",1)
					case "ipv4":f.reads["ip -4 rule show"]+="\n100: from all lookup 100"
					case "raw":f.reads["ip6tables -t raw -S"]+="-A OUTPUT -j DROP\n"
					case "foreign":f.reads["ip -6 rule show"]+="\n999: from all lookup foreign"
					case "cancel":cancel()
					}
					return true,nil
				}
				if e:=stageBoundPilotGuard(ctx,p,b,j,f,nativeClock(now));e==nil{t.Fatal("accepted fault")}
				got,e:=j.loadBoundGuard()
				n:=int(next-pilotStageAbsent)
				if e!=nil||got==nil||*got!=r||len(f.ops)!=n{t.Fatal(e,f.ops)}
				if e:=stageBoundPilotGuard(context.Background(),p,b,j,f,nativeClock(now));e==nil||len(f.ops)!=n{t.Fatal("replay")}
			})
		}
	}
}

type boundStageJournalFault struct {
	boundGuardJournalFile
	phase guardJournalPhase
	persist bool
}
func (j boundStageJournalFault) replaceBoundGuard(old *boundGuardJournalRecord,next boundGuardJournalRecord)error{
	if next.guard.phase!=j.phase{return j.boundGuardJournalFile.replaceBoundGuard(old,next)}
	if j.persist{if e:=j.boundGuardJournalFile.replaceBoundGuard(old,next);e!=nil{return e}}
	return errors.New("uncertain journal")
}

func TestBoundStageJournalFaultsAndFreshBinding(t *testing.T){
	for _,phase:=range []guardJournalPhase{guardAdding,guardOwned}{
		for _,persist:=range []bool{false,true}{
			j,p,b,now,r,f:=boundStageFixture(t)
			fault:=boundStageJournalFault{j,phase,persist}
			if e:=stageBoundPilotGuard(context.Background(),p,b,fault,f,nativeClock(now));e==nil{t.Fatal("accepted uncertain journal")}
			n:=0;if phase==guardOwned{n=3}
			if len(f.ops)!=n{t.Fatal(f.ops)}
			got,e:=j.loadBoundGuard()
			if phase==guardAdding&&!persist{
				if e==nil{t.Fatal("legacy overwritten")}
			}else{
				if phase==guardOwned&&persist{r.guard.phase=guardOwned}
				if e!=nil||got==nil||*got!=r{t.Fatal(e)}
			}
			if e:=stageBoundPilotGuard(context.Background(),p,b,j,f,nativeClock(now));e==nil||len(f.ops)!=n{t.Fatal("replayed uncertain write")}
		}
	}
	for _,kind:=range []string{"stale","historical","invariant","scope","slow"}{
		j,p,b,now,_,f:=boundStageFixture(t)
		switch kind{
		case "stale":now=now.Add(MaxEnvironmentAge+time.Second)
		case "historical":b.audit.digest[0]++
		case "invariant":b.invariant.baseline[0]++
		case "scope":f.verify=func()error{return errRuleOwnership}
		case "slow":f.verify=func()error{now=now.Add(MaxEnvironmentAge+time.Second);return nil}
		}
		clock:=func()time.Time{v:=now;now=now.Add(time.Millisecond);return v}
		if e:=stageBoundPilotGuard(context.Background(),p,b,j,f,clock);e==nil||len(f.ops)!=0{t.Fatal(kind,e,f.ops)}
		if _,e:=j.loadBoundGuard();e==nil{t.Fatal("invalid intent persisted",kind)}
	}
}

func TestBoundStagePartialIsPrivateToExactPlan(t *testing.T){
	_,p,b,now,_,f:=boundStageFixture(t)
	for _,stage:=range []pilotGuardStage{pilotStageCreated,pilotStagePopulated,pilotStageAttached}{
		if e:=f.changeGuardStage(context.Background(),p,stage);e!=nil{t.Fatal(e)}
		pair,e:=collectPilotGuardBaselineWithPlan(context.Background(),f,nativeClock(now),false,&p)
		if e!=nil||pair.invariant.stage!=stage||pair.invariant.baseline!=b.invariant.baseline{t.Fatal(stage,e)}
		if stage!=pilotStageAttached{
			if _,e:=observePilotGuardInvariant(context.Background(),f,nativeClock(now));e==nil{t.Fatal("ordinary inspector accepted partial")}
		}
	}
	// The same plan cannot normalize a foreign attempt.
	f.reads["ip6tables -t filter -S"]=strings.ReplaceAll(f.reads["ip6tables -t filter -S"],p.chain,"NXG_020000000000000000000000")
	if _,e:=collectPilotGuardBaselineWithPlan(context.Background(),f,nativeClock(now),false,&p);e==nil{t.Fatal("foreign plan accepted")}
}
