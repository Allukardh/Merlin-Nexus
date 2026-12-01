package cycle

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only guard driver. Detachment is allowed exclusively for the exact
// next started release receipt on the simulated kernel.
type capabilityReleaseSim struct{
	*capabilityKernelFake
	journal control.Store
	detaches,failDetach int
	failAfterDetach bool
	failPersist string
}
func(f *capabilityReleaseSim)Run(ctx context.Context,n string,args ...string)(string,error){
	if len(args)!=6||args[0]!="-t"||args[2]!="-D"||args[4]!="-j"{
		return f.capabilityKernelFake.Run(ctx,n,args...)
	}
	j,err:=f.journal.LoadCapability()
	if err!=nil||j==nil||len(j.Releases)==0{return "",fmt.Errorf("missing durable release receipt")}
 if j.Identity.BeforeAbsent{if j.Phase!="capability_initial_return"||validateInitialCapabilityStages(*j)!=nil{return "",fmt.Errorf("invalid initial release")}}else if ValidateCapabilityJournal(*j)!=nil{return "",fmt.Errorf("invalid ordinary release")}
	if j.Phase!="capability_release_before"&&j.Phase!="capability_release_after"&&j.Phase!="capability_initial_return"{return "",fmt.Errorf("release outside phase")}
	i:=len(j.Releases)-1
	v,c:=j.Releases[i],j.Firewall.After.Temporary[i]
	if v.Status!="started"||v.Name!=c.Name||n!=c.Binary||args[1]!=c.Table||args[3]!=c.Parent||args[5]!=c.Name{return "",fmt.Errorf("release outside exact scope")}
	k:=2+i
	o,err:=firewall.InspectTable(c,f.raw[k])
	if err!=nil||!o.Complete||!o.Attached||!o.First{return "",fmt.Errorf("guard not exact attached")}
	f.detaches++
	if f.detaches==f.failDetach&&!f.failAfterDetach{return "",fmt.Errorf("injected before detach")}
	f.raw[k]=strings.Replace(f.raw[k],"-A "+c.Parent+" -j "+c.Name+"\n","",1)
	if f.detaches==f.failDetach&&f.failAfterDetach{return "",fmt.Errorf("injected after detach")}
	return "",nil
}

// Execute a single persistence/phase/release step with a real temporary
// journal and committed record. No native backend, operational writer or
// physical proof is provided. Ambiguous errors stop the current invocation.
func capabilitySimPersistReleaseOne(ctx context.Context,r CapabilityRecoveryReader,f *capabilityReleaseSim,expected string,safe bool)(bool,error){
	return capabilitySimPersistReleaseWithEvidence(ctx,r,f,expected,safe,nil)
}
func capabilitySimPersistReleaseWithEvidence(ctx context.Context,r CapabilityRecoveryReader,f *capabilityReleaseSim,expected string,safe bool,evidence func(control.CapabilityJournal,string)error)(done bool,err error){
	lock,err:=runlock.Acquire(r.Controller.LockPath)
	if err!=nil{return false,err}
	defer func(){if e:=lock.Release();err==nil&&e!=nil{done=false;err=e}}()
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return false,fmt.Errorf("missing simulated journal")}
	if err=ValidateCapabilityJournal(*j);err!=nil{return false,err}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||d!=expected{return false,fmt.Errorf("stale simulated journal")}
	active,want:="after",j.Identity.AfterDigest
	switch j.Phase{
	case "capability_persist","capability_release_after":
	case "capability_rollback","capability_release_before":active,want="before",j.Identity.BeforeDigest
	default:return false,fmt.Errorf("unsupported simulated phase")
	}
	audit:=func()(runtime.CapabilityGuardState,runtime.CapabilityGuardState,string,error){
		fail:=func(e error)(runtime.CapabilityGuardState,runtime.CapabilityGuardState,string,error){return "","","",e}
		if !safe{return fail(fmt.Errorf("simulated independent safety unavailable"))}
		if err:=ctx.Err();err!=nil{return fail(err)}
		current,err:=r.Controller.Journal.LoadCapability()
		if err!=nil||current==nil{return fail(fmt.Errorf("missing simulated journal"))}
		fp,err:=control.CapabilityJournalFingerprint(*current)
		if err!=nil||fp!=d{return fail(fmt.Errorf("simulated journal drift"))}
		side,_,err:=r.readSide(*j)
		if err!=nil{return fail(err)}
		if side!=want&&(j.Phase!="capability_persist"||side!=j.Identity.BeforeDigest){return fail(fmt.Errorf("wrong committed side"))}
		k,err:=InspectCapabilityKernel(ctx,f,*j)
		if err!=nil{return fail(err)}
		if k.ActiveSide!=active{return fail(fmt.Errorf("wrong active side"))}
		if evidence!=nil{if err=evidence(*j,d);err!=nil{return fail(err)}}
		return k.Guard4,k.Guard6,side,nil
	}
	g4,g6,side,err:=audit()
	if err!=nil{return false,err}
	advance:=func(step CapabilityJournalStep)error{
		next,err:=advanceCapabilityJournalFileLocked(ctx,r.Controller.Journal,d,step,j.UpdatedUnix+1)
		if err!=nil{return err}
		j=&next
		d,err=control.CapabilityJournalFingerprint(next)
		return err
	}
	if j.Phase=="capability_persist"||j.Phase=="capability_rollback"{
		if g4!=runtime.CapabilityGuardAttached||g6!=runtime.CapabilityGuardAttached{return false,fmt.Errorf("both guards required")}
		if side!=want{
			if evidence!=nil{return false,fmt.Errorf("integrated release requires actual committed writer first")}
			if f.failPersist=="before"{return false,fmt.Errorf("injected before persistence")}
			if err=capabilitySimReplace(r.Committed.Path,j.After);err!=nil{return false,err}
			if f.failPersist=="after"{return false,fmt.Errorf("injected after persistence")}
			_,_,side,err=audit()
			if err!=nil||side!=want{return false,fmt.Errorf("persisted state not verified: %v",err)}
		}
		if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_release_"+active});err!=nil{return false,err}
		_,_,_,err=audit()
		return false,err
	}
	i:=len(j.Releases)
	started:=i>0&&j.Releases[i-1].Status=="started"
	if started{i--}
	if i==2{
		if g4!=runtime.CapabilityGuardDetached||g6!=runtime.CapabilityGuardDetached{return false,fmt.Errorf("guards remain")}
		if err=advance(CapabilityJournalStep{Kind:"phase",Phase:"capability_cleanup_"+active});err!=nil{return false,err}
		_,_,_,err=audit()
		return err==nil,err
	}
	c:=j.Firewall.After.Temporary[i]
	if !started{if err=advance(CapabilityJournalStep{Kind:"release",Name:c.Name,Status:"started"});err!=nil{return false,err}}
	if _,_,_,err=audit();err!=nil{return false,err}
	if err=(firewall.Driver{Runner:f}).Detach(ctx,c);err!=nil{return false,err}
	g4,g6,_,err=audit()
	if err!=nil{return false,err}
	if []runtime.CapabilityGuardState{g4,g6}[i]!=runtime.CapabilityGuardDetached{return false,fmt.Errorf("detachment not verified")}
	if err=advance(CapabilityJournalStep{Kind:"release",Name:c.Name,Status:"detached"});err!=nil{return false,err}
	_,_,_,err=audit()
	return false,err
}

func capabilityPersistFixture(t *testing.T,rollback,recovery bool)control.CapabilityJournal{
	t.Helper()
	j:=capabilityJournalFixture(t)
	if recovery{j=capabilityRecoveryJournalFixture(t)}
	j=capabilityAdvanceGuarded(t,j)
	j=capabilityAdvancePhase(t,j,"capability_apply")
	if rollback{return capabilityAdvancePhase(t,j,"capability_rollback")}
	j=capabilityAdvancePhase(t,j,"capability_verify")
	return capabilityAdvancePhase(t,j,"capability_persist")
}

func TestCapabilitySimPersistReleaseCleanup(t *testing.T){
	for _,rollback:=range []bool{false,true}{
		for _,recovery:=range []bool{false,true}{
			for _,fault:=range []string{"persist_before","persist_after","detach_before","detach_after"}{
				if rollback&&strings.HasPrefix(fault,"persist"){continue}
				t.Run(fmt.Sprintf("rollback_%t_recovery_%t_%s",rollback,recovery,fault),func(t *testing.T){
					j:=capabilityPersistFixture(t,rollback,recovery)
					r,_,_:=capabilityReaderFixture(t,j,false)
					f:=&capabilityReleaseSim{capabilityKernelFake:capabilityKernelFixture(j,!rollback,true,true),journal:r.Controller.Journal}
					if strings.HasPrefix(fault,"persist"){f.failPersist=strings.TrimPrefix(fault,"persist_")}else{f.failDetach=1;f.failAfterDetach=fault=="detach_after"}
					failed:=false
					for step:=0;step<5;step++{
						current,err:=r.Controller.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal(err)}
						fp,err:=control.CapabilityJournalFingerprint(*current);if err!=nil{t.Fatal(err)}
						done,err:=capabilitySimPersistReleaseOne(context.Background(),r,f,fp,true)
						if err!=nil{
							if failed||done{t.Fatalf("unexpected fault %v",err)}
							failed=true
							pending,e:=r.Controller.Journal.LoadCapability();if e!=nil||pending==nil{t.Fatal(e)}
							if _,e=InspectCapabilityKernel(context.Background(),f,*pending);e!=nil{t.Fatal(e)}
							side,_,e:=r.readSide(*pending);if e!=nil{t.Fatal(e)}
							if fault=="persist_before"&&side!=j.Identity.BeforeDigest||fault=="persist_after"&&side!=j.Identity.AfterDigest{t.Fatal("wrong persisted fault boundary")}
							if strings.HasPrefix(fault,"detach")&&(len(pending.Releases)!=1||pending.Releases[0].Status!="started"){t.Fatal("lost release receipt")}
							f.failPersist="";f.failDetach=0
							continue
						}
						if done{if step!=4{t.Fatalf("unexpected completion at %d",step)};break}
					}
					if !failed{t.Fatal("fault did not execute")}
					current,err:=r.Controller.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal(err)}
					if len(current.CleanupNames())!=5||len(current.Releases)!=2{t.Fatal("cleanup boundary not reached")}
					want:=j.Identity.AfterDigest;if rollback{want=j.Identity.BeforeDigest}
					side,_,err:=r.readSide(*current);if err!=nil||side!=want{t.Fatal("wrong final persisted side",err)}
					// Continue using the exact kernel already produced, not a new fixture.
					clean:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:r.Controller.Journal,chains:capabilityRetiredChains(*current)}
					for i:=0;i<5;i++{
						cur,err:=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
						fp,err:=control.CapabilityJournalFingerprint(*cur);if err!=nil{t.Fatal(err)}
						done,err:=capabilitySimCleanupOne(context.Background(),r,clean,fp,true)
						if err!=nil||done!=(i==4){t.Fatalf("cleanup %d %t %v",i,done,err)}
					}
				})
			}
		}
	}
}
func TestCapabilitySimPersistReleaseRejectsUnsafeAndWrongSides(t *testing.T){
	j:=capabilityPersistFixture(t,false,false)
	r,d,_:=capabilityReaderFixture(t,j,false)
	f:=&capabilityReleaseSim{capabilityKernelFake:capabilityKernelFixture(j,true,true,true),journal:r.Controller.Journal}
	for _,v:=range []struct{fp string;safe bool}{{"stale",true},{d,false}}{
		if _,err:=capabilitySimPersistReleaseOne(context.Background(),r,f,v.fp,v.safe);err==nil{t.Fatal("unsafe admitted")}
	}
	lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
	if _,err=capabilitySimPersistReleaseOne(context.Background(),r,f,d,true);err==nil{t.Fatal("busy admitted")}
	if err=lock.Release();err!=nil{t.Fatal(err)}
	f.capabilityKernelFake=capabilityKernelFixture(j,false,true,true)
	if _,err=capabilitySimPersistReleaseOne(context.Background(),r,f,d,true);err==nil{t.Fatal("wrong active side admitted")}
	if err=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);err!=nil{t.Fatal(err)}
	f.capabilityKernelFake=capabilityKernelFixture(j,true,true,true)
	if _,err=capabilitySimPersistReleaseOne(context.Background(),r,f,d,true);err==nil{t.Fatal("wrong committed side admitted")}
	if f.detaches!=0{t.Fatal("unexpected detach")}
}
