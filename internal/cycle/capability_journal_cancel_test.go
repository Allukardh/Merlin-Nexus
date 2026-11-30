package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityPristineCancelPreservesCommittedAndKernel(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		for _,fault:=range []string{"none","before_remove","after_remove"}{
			j:=capabilityJournalFixture(t);if recovery{j=capabilityRecoveryJournalFixture(t)}
			r,d,_:=capabilityReaderFixture(t,j,false)
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,false,false,false)}
			before:=f.raw
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			v:=capabilityAuditEvidence(t,j,d,"before")
			ind:=func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
			injected:=errors.New("simulated cancellation interruption")
			cancel:=func()error{return cancelPristineCapabilityJournalLocked(context.Background(),r,d,f,"1.1.1.1","2606:4700:4700::1111",ind,func()int64{return v.ObservedUnix},10,func(at string)error{if at==fault{return injected};return nil})}
			err=cancel()
			if fault=="none"&&err!=nil||fault!="none"&&!errors.Is(err,injected){t.Fatal("cancel",fault,err)}
			if fault=="before_remove"{
				if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal changed")}
				fault="none";if err=cancel();err!=nil{t.Fatal(err)}
			}
			if _,err=os.Lstat(r.Controller.Journal.Path);!os.IsNotExist(err){t.Fatal("journal remains",err)}
			if err=cancel();err==nil{t.Fatal("blind cancellation accepted")}
			raw,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,prior)||f.raw!=before{t.Fatal("prior policy changed",err)}
			if err=lock.Release();err!=nil{t.Fatal(err)}
		}
	}
}
func TestCapabilityPristineCancelRefusesStageAndUnsafeEvidence(t *testing.T){
	for _,name:=range []string{"started","staged","unrecorded","wrong_side","path","stale","drift"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityJournalFixture(t)
			c:=j.Firewall.After.Final[0]
			switch name{
			case "started":j=capabilityAdvance(t,j,CapabilityJournalStep{Kind:"stage",Name:c.Name,Status:"started"})
			case "staged":j=capabilityAdvancePair(t,j,"stage",c.Name,"created_complete")
			}
			r,d,_:=capabilityReaderFixture(t,j,name=="wrong_side")
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,false,false,false)}
			if name=="unrecorded"{capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,len(c.Rules))}
			v:=capabilityAuditEvidence(t,j,d,"before")
			if name=="path"{v.PathSafe=false}
			if name=="stale"{v.ObservedUnix=j.UpdatedUnix-1}
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
			err=cancelPristineCapabilityJournalLocked(context.Background(),r,d,f,"1.1.1.1","2606:4700:4700::1111",func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil},func()int64{return j.UpdatedUnix+1},10,func(at string)error{
				if name=="drift"&&at=="before_remove"{f.raw[2]+="-N NXUNKNOWN\n"}
				return nil
			})
			if err==nil{t.Fatal("unsafe cancellation admitted")}
			if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal lost")}
			raw,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,prior){t.Fatal("committed changed",err)}
		})
	}
}
