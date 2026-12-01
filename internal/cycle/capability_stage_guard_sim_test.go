package cycle

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only mutation runner for initial stage and guard attachment.
// Every mutation requires the exact persisted started receipt.
type capabilityStageGuardSim struct{
	*capabilityKernelFake
	journal control.Store
	mutations,failAt int
	failAfter bool
}
func(f *capabilityStageGuardSim)Run(ctx context.Context,n string,args ...string)(string,error){
	if err:=ctx.Err();err!=nil{return "",err}
	if len(args)<3||args[0]!="-t"||(args[2]!="-N"&&args[2]!="-A"&&args[2]!="-I"){
		return f.capabilityKernelFake.Run(ctx,n,args...)
	}
	j,err:=f.journal.LoadCapability()
	if err!=nil||j==nil{return "",fmt.Errorf("missing simulation journal")}
 if j.Identity.BeforeAbsent{
  if err=validateInitialCapabilityStages(*j);err!=nil{return "",err}
 }else if err=ValidateCapabilityJournal(*j);err!=nil{return "",err}
	var c firewall.Chain
	switch j.Phase{
	case "capability_prepare","capability_initial_prepare":
		if len(j.Stages)==0||args[2]=="-I"{return "",fmt.Errorf("missing stage receipt")}
		i:=len(j.Stages)-1
		v:=j.Stages[i]
		if v.Status!="started"{return "",fmt.Errorf("stage not started")}
		planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
		c=planned[i]
		if v.Name!=c.Name{return "",fmt.Errorf("stage receipt mismatch")}
	case "capability_guard","capability_initial_guard":
		if len(j.Guards)==0||args[2]!="-I"{return "",fmt.Errorf("missing guard receipt")}
		i:=len(j.Guards)-1
		v:=j.Guards[i]
		c=j.Firewall.After.Temporary[i]
		if v.Status!="started"||v.Name!=c.Name{return "",fmt.Errorf("guard not started")}
	default:return "",fmt.Errorf("mutation outside preparation")
	}
	if c.Binary!=n||c.Table!=args[1]{return "",fmt.Errorf("mutation outside table scope")}
	k:=2
	if c.Binary=="ip6tables"{k=3;if c.Table=="mangle"{k=4}}
	o,err:=firewall.InspectTable(c,f.raw[k])
	if err!=nil{return "",err}
	switch args[2]{
	case "-N":
		if len(args)!=4||args[3]!=c.Name||o.Exists||o.Attached{return "",fmt.Errorf("invalid creation")}
	case "-A":
		if len(args)<5||args[3]!=c.Name||!o.Exists||o.Attached||o.PrefixLength>=len(c.Rules)||!reflect.DeepEqual(args[4:],c.Rules[o.PrefixLength]){return "",fmt.Errorf("invalid append")}
	case "-I":
		if !reflect.DeepEqual(args[3:],[]string{c.Parent,"1","-j",c.Name})||!o.Complete||o.Attached{return "",fmt.Errorf("invalid guard insertion")}
	}
	f.mutations++
	if f.mutations==f.failAt&&!f.failAfter{return "",fmt.Errorf("injected before effect")}
	switch args[2]{
	case "-N":capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,0)
	case "-A":capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,o.PrefixLength+1)
	case "-I":
		first:="-A "+c.Parent+" "
		i:=strings.Index(f.raw[k],first)
		if i<0{return "",fmt.Errorf("parent fixture empty")}
		f.raw[k]=f.raw[k][:i]+first+"-j "+c.Name+"\n"+f.raw[k][i:]
	}
	if f.mutations==f.failAt&&f.failAfter{return "",fmt.Errorf("injected after effect")}
	return "",nil
}

// One bounded stage or guard operation. An interrupted stage or guard is
// deliberately review-only, even if the observed result looks complete.
// This mirrors the current recovery reader; no adoption on restart.
func capabilitySimStageGuardOne(ctx context.Context,r CapabilityRecoveryReader,f *capabilityStageGuardSim,expected string,admitted bool)(done bool,err error){
	lock,err:=runlock.Acquire(r.Controller.LockPath)
	if err!=nil{return false,err}
	defer func(){if e:=lock.Release();err==nil&&e!=nil{done=false;err=e}}()
	if !admitted{return false,fmt.Errorf("simulated independent admission missing")}
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return false,fmt.Errorf("missing simulation journal")}
	if err=ValidateCapabilityJournal(*j);err!=nil{return false,err}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||d!=expected{return false,fmt.Errorf("stale simulation journal")}
	audit:=func()error{
		if err:=ctx.Err();err!=nil{return err}
		cur,err:=r.Controller.Journal.LoadCapability()
		if err!=nil||cur==nil{return fmt.Errorf("journal unavailable")}
		fp,err:=control.CapabilityJournalFingerprint(*cur)
		if err!=nil||fp!=d{return fmt.Errorf("journal changed")}
		side,_,err:=r.readSide(*j)
		if err!=nil||side!=j.Identity.BeforeDigest{return fmt.Errorf("prior committed side required")}
		k,err:=InspectCapabilityKernel(ctx,f,*j)
		if err!=nil{return err}
		if k.ActiveSide!="before"{return fmt.Errorf("prior active side required")}
		return nil
	}
	if err=audit();err!=nil{return false,err}
	advance:=func(step CapabilityJournalStep)error{
		next,err:=advanceCapabilityJournalFileLocked(ctx,r.Controller.Journal,d,step,j.UpdatedUnix+1)
		if err!=nil{return err}
		j=&next
		d,err=control.CapabilityJournalFingerprint(next)
		return err
	}
	driver:=firewall.Driver{Runner:f}
	switch j.Phase{
	case "capability_prepare":
		i:=len(j.Stages)
		if i>0&&j.Stages[i-1].Status!="created_complete"{return false,fmt.Errorf("uncertain stage requires review")}
		planned:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
		if i==len(planned){
			if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_guard"});err!=nil{return false,err}
			return false,audit()
		}
		c:=planned[i]
		if err=advance(CapabilityJournalStep{Kind:"stage",Name:c.Name,Status:"started"});err!=nil{return false,err}
		created,e:=driver.StageTracked(ctx,c)
		if e!=nil{
			status:="uncertain"
			if created{status="created_partial"}
			if err=advance(CapabilityJournalStep{Kind:"stage",Name:c.Name,Status:status});err!=nil{return false,err}
			return false,e
		}
		if !created{return false,fmt.Errorf("creation not confirmed")}
		o,err:=driver.Inspect(ctx,c)
		if err!=nil||!o.Complete||o.Attached{return false,fmt.Errorf("stage not confirmed")}
		if err=advance(CapabilityJournalStep{Kind:"stage",Name:c.Name,Status:"created_complete"});err!=nil{return false,err}
		return false,audit()
	case "capability_guard":
		i:=len(j.Guards)
		if i>0&&j.Guards[i-1].Status!="attached"{return false,fmt.Errorf("interrupted guard requires review")}
		if i==2{
			if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_apply"});err!=nil{return false,err}
			err=audit()
			return err==nil,err
		}
		c:=j.Firewall.After.Temporary[i]
		if err=advance(CapabilityJournalStep{Kind:"guard",Name:c.Name,Status:"started"});err!=nil{return false,err}
		if err=audit();err!=nil{return false,err}
		if err=driver.AttachFirst(ctx,c);err!=nil{return false,err}
		if err=audit();err!=nil{return false,err}
		o,err:=driver.Inspect(ctx,c)
		if err!=nil||!o.Complete||!o.Attached||!o.First{return false,fmt.Errorf("guard not confirmed")}
		if err=advance(CapabilityJournalStep{Kind:"guard",Name:c.Name,Status:"attached"});err!=nil{return false,err}
		return false,audit()
	default:return false,fmt.Errorf("unsupported preparation phase")
	}
}
func capabilitySimFingerprint(t *testing.T,r CapabilityRecoveryReader)string{
	t.Helper()
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{t.Fatal("journal missing",err)}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil{t.Fatal(err)}
	return d
}
func TestCapabilitySimStageGuardBothDirections(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		t.Run(fmt.Sprint(recovery),func(t *testing.T){
			j:=capabilityJournalFixture(t)
			if recovery{j=capabilityRecoveryJournalFixture(t)}
			r,_,_:=capabilityReaderFixture(t,j,false)
			f:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal}
			for i:=0;i<9;i++{
				done,err:=capabilitySimStageGuardOne(context.Background(),r,f,capabilitySimFingerprint(t,r),true)
				if err!=nil||done!=(i==8){t.Fatalf("step %d done %t / %v",i,done,err)}
			}
			cur,err:=r.Controller.Journal.LoadCapability()
			if err!=nil||cur==nil||cur.Phase!="capability_apply"||len(cur.Stages)!=5||len(cur.Guards)!=2{t.Fatal("apply not reached",err)}
			k,err:=InspectCapabilityKernel(context.Background(),f,*cur)
			if err!=nil||k.ActiveSide!="before"||k.Guard4!=runtime.CapabilityGuardAttached||k.Guard6!=runtime.CapabilityGuardAttached{t.Fatalf("incorrect guarded state %+v / %v",k,err)}
		})
	}
}
func TestCapabilitySimStageGuardInterruptedEveryMutation(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		j:=capabilityJournalFixture(t)
		if recovery{j=capabilityRecoveryJournalFixture(t)}
		total:=2
		for _,c:=range append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...){total+=1+len(c.Rules)}
		for at:=1;at<=total;at++{
			for _,after:=range []bool{false,true}{
				t.Run(fmt.Sprintf("recovery_%t_at_%d_after_%t",recovery,at,after),func(t *testing.T){
					r,_,_:=capabilityReaderFixture(t,j,false)
					f:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal,failAt:at,failAfter:after}
					failed:=false
					for i:=0;i<9;i++{
						done,err:=capabilitySimStageGuardOne(context.Background(),r,f,capabilitySimFingerprint(t,r),true)
						if err!=nil{failed=true;break}
						if done{t.Fatal("completed despite scheduled fault")}
					}
					if !failed||f.mutations!=at{t.Fatal("fault not reached",f.mutations)}
					pending,err:=r.Controller.Journal.LoadCapability()
					if err!=nil||pending==nil{t.Fatal(err)}
					if pending.Phase=="capability_prepare"{
						s:=pending.Stages[len(pending.Stages)-1].Status
						if s!="uncertain"&&s!="created_partial"{t.Fatal("stage failure receipt missing",s)}
					}else if pending.Phase=="capability_guard"{
						if pending.Guards[len(pending.Guards)-1].Status!="started"{t.Fatal("guard started receipt missing")}
					}else{t.Fatal("advanced past failure",pending.Phase)}
					f.failAt=0
					before:=f.mutations
					if done,err:=capabilitySimStageGuardOne(context.Background(),r,f,capabilitySimFingerprint(t,r),true);err==nil||done||f.mutations!=before{t.Fatal("uncertain effects adopted or retried")}
				})
			}
		}
	}
}
func TestCapabilitySimStageGuardRefusesUnownedAndUnadmitted(t *testing.T){
	j:=capabilityJournalFixture(t)
	r,d,_:=capabilityReaderFixture(t,j,false)
	f:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal}
	if _,err:=capabilitySimStageGuardOne(context.Background(),r,f,d,false);err==nil{t.Fatal("unadmitted stage")}
	if _,err:=capabilitySimStageGuardOne(context.Background(),r,f,"stale",true);err==nil{t.Fatal("stale stage")}
	c:=j.Firewall.After.Final[0]
	capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,len(c.Rules))
	if _,err:=capabilitySimStageGuardOne(context.Background(),r,f,d,true);err==nil||f.mutations!=0{t.Fatal("unowned stage adopted")}
}
