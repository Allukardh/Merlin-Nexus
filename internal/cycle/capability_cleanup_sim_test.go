package cycle

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Test-only executor. All mutations go exclusively to the fake kernel or
// private temporary files. Never wire this to a native runner.
type capabilityCleanupSim struct{
	*capabilityKernelFake
	journal control.Store
	chains []firewall.Chain
	mutations,failAt int
	failAfter bool
}
func(f *capabilityCleanupSim)Run(ctx context.Context,n string,args ...string)(string,error){
	if len(args)<3||args[0]!="-t"||(args[2]!="-D"&&args[2]!="-X"){
		return f.capabilityKernelFake.Run(ctx,n,args...)
	}
	if len(args)<4{return "",fmt.Errorf("invalid simulated mutation")}
	j,err:=f.journal.LoadCapability()
	if err!=nil||j==nil||ValidateCapabilityJournal(*j)!=nil||len(j.Cleanup)==0{return "",fmt.Errorf("no durable cleanup receipt")}
	last:=j.Cleanup[len(j.Cleanup)-1]
	if last.Status!="started"||last.Name!=args[3]{return "",fmt.Errorf("mutation outside started receipt")}
	for _,c:=range f.chains{
		if c.Name!=args[3]||c.Binary!=n||c.Table!=args[1]{continue}
		k:=2
		if c.Binary=="ip6tables"{k=3;if c.Table=="mangle"{k=4}}
		o,err:=firewall.InspectTable(c,f.raw[k])
		if err!=nil||!o.Exists||o.Attached{return "",fmt.Errorf("not an owned detached chain")}
		prefix:=o.PrefixLength
		switch args[2]{
		case "-D":
			if prefix==0||!reflect.DeepEqual(args[4:],c.Rules[prefix-1]){return "",fmt.Errorf("non-tail deletion")}
		case "-X":
			if prefix!=0||len(args)!=4{return "",fmt.Errorf("nonempty or invalid deletion")}
		}
		f.mutations++
		if f.mutations==f.failAt&&!f.failAfter{return "",fmt.Errorf("injected before effect")}
		if args[2]=="-D"{capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,prefix-1)}else{capabilityRemoveFixtureChain(f.capabilityKernelFake,c,false,0)}
		if f.mutations==f.failAt&&f.failAfter{return "",fmt.Errorf("injected after effect")}
		return "",nil
	}
	return "",fmt.Errorf("unexpected simulated chain")
}

// Atomic replacement in the test directory, with actual file and parent
// sync, compare before write and exact readback. This is not a Store API.
func capabilitySimSave(r CapabilityRecoveryReader,expected string,j control.CapabilityJournal)error{
	current,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||current==nil{return fmt.Errorf("missing simulation journal")}
	d,err:=control.CapabilityJournalFingerprint(*current)
	if err!=nil||d!=expected{return fmt.Errorf("simulation journal changed")}
	raw,err:=control.EncodeCapabilityJournal(j)
	if err!=nil{return err}
	return capabilitySimReplace(r.Controller.Journal.Path,raw)
}

// Shared test-only atomic replacement for the simulated journal and state.
func capabilitySimReplace(path string,raw []byte)error{
	dir:=filepath.Dir(path)
	f,err:=os.CreateTemp(dir,".capability-sim-*")
	if err!=nil{return err}
	defer os.Remove(f.Name())
	defer f.Close()
	if _,err=f.Write(raw);err!=nil{return err}
	if err=f.Sync();err!=nil{return err}
	if err=f.Close();err!=nil{return err}
	if err=os.Rename(f.Name(),path);err!=nil{return err}
	parent,err:=os.Open(dir)
	if err!=nil{return err}
	defer parent.Close()
	if err=parent.Sync();err!=nil{return err}
	got,err:=os.ReadFile(path)
	if err!=nil||!reflect.DeepEqual(got,raw){return fmt.Errorf("simulation journal readback mismatch")}
	return nil
}

// Execute at most one retired chain under the same lock as recovery.
// On ambiguous effect return without confirming; the next invocation
// independently re-observes the exact detached prefix or absence.
func capabilitySimCleanupOne(ctx context.Context,r CapabilityRecoveryReader,f *capabilityCleanupSim,expected string,safe bool)(done bool,err error){
	lock,err:=runlock.Acquire(r.Controller.LockPath)
	if err!=nil{return false,err}
	defer func(){if e:=lock.Release();err==nil&&e!=nil{done=false;err=e}}()
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return false,fmt.Errorf("missing simulation journal")}
	if err=ValidateCapabilityJournal(*j);err!=nil{return false,err}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||d!=expected{return false,fmt.Errorf("stale simulation journal")}
	names:=j.CleanupNames()
	if len(names)!=5{return false,fmt.Errorf("invalid simulation cleanup phase")}
	want:=j.Identity.AfterDigest
	if j.Phase=="capability_cleanup_before"{want=j.Identity.BeforeDigest}
	audit:=func()error{
		if !safe{return fmt.Errorf("simulated independent safety unavailable")}
		if err:=ctx.Err();err!=nil{return err}
		current,err:=r.Controller.Journal.LoadCapability()
		if err!=nil||current==nil{return fmt.Errorf("missing simulation journal")}
		fp,err:=control.CapabilityJournalFingerprint(*current)
		if err!=nil||fp!=d{return fmt.Errorf("simulation journal drift")}
		side,_,err:=r.readSide(*j)
		if err!=nil||side!=want{return fmt.Errorf("simulation committed side mismatch")}
		_,err=InspectCapabilityKernel(ctx,f,*j)
		return err
	}
	if err=audit();err!=nil{return false,err}
	i:=len(j.Cleanup)
	started:=i>0&&j.Cleanup[i-1].Status=="started"
	if started{i--}
	if i==len(names){return true,nil}
	advance:=func(status string)error{
		next,err:=AdvanceCapabilityJournal(*j,d,CapabilityJournalStep{Kind:"cleanup",Name:names[i],Status:status},j.UpdatedUnix+1)
		if err!=nil{return err}
		if err=capabilitySimSave(r,d,next);err!=nil{return err}
		j=&next
		d,err=control.CapabilityJournalFingerprint(next)
		return err
	}
	if !started{if err=advance("started");err!=nil{return false,err}}
	c:=f.chains[i]
	if c.Name!=names[i]{return false,fmt.Errorf("simulation chain scope mismatch")}
	if err=(firewall.Driver{Runner:f}).RemoveDetachedChecked(ctx,c,audit);err!=nil{return false,err}
	if err=audit();err!=nil{return false,err}
	o,err:=(firewall.Driver{Runner:f}).Inspect(ctx,c)
	if err!=nil||o.Exists||o.Attached{return false,fmt.Errorf("simulation absence not proved")}
	if err=advance("deleted");err!=nil{return false,err}
	if err=audit();err!=nil{return false,err}
	return i==len(names)-1,nil
}

func TestCapabilitySimCleanupDurableInterruption(t *testing.T){
	for _,rollback:=range []bool{false,true}{
		for _,recovery:=range []bool{false,true}{
			for _,afterEffect:=range []bool{false,true}{
				t.Run(fmt.Sprintf("rollback_%t_recovery_%t_after_%t",rollback,recovery,afterEffect),func(t *testing.T){
					j:=capabilityCleanupFixture(t,rollback,recovery)
					r,d,_:=capabilityReaderFixture(t,j,!rollback)
					f:=&capabilityCleanupSim{capabilityKernelFake:capabilityKernelFixture(j,!rollback,false,false),journal:r.Controller.Journal,chains:capabilityRetiredChains(j),failAt:1,failAfter:afterEffect}
					state,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
					if done,err:=capabilitySimCleanupOne(context.Background(),r,f,d,true);err==nil||done{t.Fatal("fault not retained")}
					pending,err:=r.Controller.Journal.LoadCapability()
					if err!=nil||pending==nil||len(pending.Cleanup)!=1||pending.Cleanup[0].Status!="started"{t.Fatalf("missing durable started receipt: %v",err)}
					if _,err=InspectCapabilityKernel(context.Background(),f,*pending);err!=nil{t.Fatal(err)}
					f.failAt=0
					for i:=0;i<5;i++{
						current,err:=r.Controller.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal(err)}
						fp,err:=control.CapabilityJournalFingerprint(*current);if err!=nil{t.Fatal(err)}
						done,err:=capabilitySimCleanupOne(context.Background(),r,f,fp,true)
						if err!=nil||done!=(i==4){t.Fatalf("step %d: done %t / %v",i,done,err)}
					}
					current,err:=r.Controller.Journal.LoadCapability()
					if err!=nil||current==nil||len(current.Cleanup)!=5{t.Fatal("final journal missing",err)}
					for _,v:=range current.Cleanup{if v.Status!="deleted"{t.Fatal("unconfirmed cleanup",v)}}
					o,err:=InspectCapabilityKernel(context.Background(),f,*current)
					if err!=nil{t.Fatal(err)}
					for _,v:=range o.Cleanup{if v.Exists{t.Fatal("retired chain remains",v)}}
					got,err:=os.ReadFile(r.Committed.Path)
					if err!=nil||!reflect.DeepEqual(got,state){t.Fatal("committed record changed",err)}
				})
			}
		}
	}
}
func TestCapabilitySimCleanupRejectsStaleOrUnsafe(t *testing.T){
	j:=capabilityCleanupFixture(t,false,false)
	r,d,_:=capabilityReaderFixture(t,j,true)
	f:=&capabilityCleanupSim{capabilityKernelFake:capabilityKernelFixture(j,true,false,false),journal:r.Controller.Journal,chains:capabilityRetiredChains(j)}
	for _,tc:=range []struct{digest string;safe bool}{{"stale",true},{d,false}}{
		if _,err:=capabilitySimCleanupOne(context.Background(),r,f,tc.digest,tc.safe);err==nil{t.Fatal("unsafe simulation accepted")}
	}
	lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
	if _,err=capabilitySimCleanupOne(context.Background(),r,f,d,true);err==nil{t.Fatal("lock contention accepted")}
	if err=lock.Release();err!=nil{t.Fatal(err)}
	if err=os.WriteFile(r.Committed.Path,j.Before,0600);err!=nil{t.Fatal(err)}
	if _,err=capabilitySimCleanupOne(context.Background(),r,f,d,true);err==nil{t.Fatal("wrong side accepted")}
	if f.mutations!=0{t.Fatal("unexpected mutation")}
}
func TestCapabilitySimCleanupResumesAfterChainAlreadyDeleted(t *testing.T){
	j:=capabilityCleanupFixture(t,false,false)
	r,d,_:=capabilityReaderFixture(t,j,true)
	chains:=capabilityRetiredChains(j)
	f:=&capabilityCleanupSim{capabilityKernelFake:capabilityKernelFixture(j,true,false,false),journal:r.Controller.Journal,chains:chains,failAt:len(chains[0].Rules)+1,failAfter:true}
	if _,err:=capabilitySimCleanupOne(context.Background(),r,f,d,true);err==nil{t.Fatal("expected fault after chain deletion")}
	current,err:=r.Controller.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal(err)}
	fp,err:=control.CapabilityJournalFingerprint(*current);if err!=nil{t.Fatal(err)}
	before:=f.mutations
	f.failAt=0
	if _,err=capabilitySimCleanupOne(context.Background(),r,f,fp,true);err!=nil{t.Fatal(err)}
	if f.mutations!=before{t.Fatal("repeated deletion of absent chain")}
	current,err=r.Controller.Journal.LoadCapability()
	if err!=nil||current==nil||current.Cleanup[0].Status!="deleted"{t.Fatal("absence not confirmed",err)}
}
