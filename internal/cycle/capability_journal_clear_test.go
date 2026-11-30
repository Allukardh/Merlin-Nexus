package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func capabilityCompletedFixture(t *testing.T,rollback,recovery bool)(control.CapabilityJournal,*capabilityAuditFake){
	t.Helper()
	j:=capabilityCleanupFixture(t,rollback,recovery)
	f:=capabilityKernelFixture(j,!rollback,false,false)
	for _,c:=range capabilityRetiredChains(j){
		j=capabilityAdvancePair(t,j,"cleanup",c.Name,"deleted")
		capabilityRemoveFixtureChain(f,c,false,0)
	}
	return j,&capabilityAuditFake{capabilityKernelFake:f}
}
func TestCapabilityFinalClearExactCompletedBothSides(t *testing.T){
	for _,rollback:=range []bool{false,true}{
		for _,recovery:=range []bool{false,true}{
			for _,fault:=range []string{"none","before_remove","after_remove"}{
				j,f:=capabilityCompletedFixture(t,rollback,recovery)
				r,d,_:=capabilityReaderFixture(t,j,!rollback)
				side:="after";if rollback{side="before"}
				v:=capabilityAuditEvidence(t,j,d,side)
				independent:=func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil}
				prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
				lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
				injected:=errors.New("simulated clear interruption")
				clear:=func()error{return clearCompletedCapabilityJournalLocked(context.Background(),r,d,f,"1.1.1.1","2606:4700:4700::1111",independent,func()int64{return v.ObservedUnix},10,func(at string)error{if at==fault{return injected};return nil})}
				err=clear()
				if fault=="none"&&err!=nil||fault!="none"&&!errors.Is(err,injected){t.Fatalf("%s: %v",fault,err)}
				if fault=="before_remove"{
					if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal changed before removal")}
					fault="none"
					if err=clear();err!=nil{t.Fatal("reobserved clear failed",err)}
				}
				if _,err=os.Lstat(r.Controller.Journal.Path);!os.IsNotExist(err){t.Fatal("journal not absent",err)}
				if err=clear();err==nil{t.Fatal("blind second clear accepted")}
				after,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(after,prior){t.Fatal("committed bytes changed",err)}
				if err=lock.Release();err!=nil{t.Fatal(err)}
			}
		}
	}
}
func TestCapabilityFinalClearRejectsIncompleteOrChangedEvidence(t *testing.T){
	for _,name:=range []string{"incomplete","recreated","scope","path","containment","stale","wrong_side","route","drift","journal_drift"}{
		t.Run(name,func(t *testing.T){
			j,f:=capabilityCompletedFixture(t,false,false)
			switch name{
			case "incomplete":
				j.Cleanup=j.Cleanup[:4]
				c:=capabilityRetiredChains(j)[4]
				capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,len(c.Rules))
			case "recreated":
				c:=capabilityRetiredChains(j)[0]
				capabilityRemoveFixtureChain(f.capabilityKernelFake,c,true,len(c.Rules))
			}
			r,d,_:=capabilityReaderFixture(t,j,name!="wrong_side")
			v:=capabilityAuditEvidence(t,j,d,"after")
			switch name{
			case "scope":v.ScopeComplete=false
			case "path":v.PathSafe=false
			case "containment":v.ContainmentSafe=false
			case "stale":v.ObservedUnix=j.UpdatedUnix-1
			case "route":f.wrongRoute=true
			}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
			err=clearCompletedCapabilityJournalLocked(context.Background(),r,d,f,"1.1.1.1","",func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil},func()int64{return j.UpdatedUnix+1},10,func(at string)error{
				if at!="before_remove"{return nil}
				switch name{
				case "drift":f.raw[2]+="-N NXUNKNOWN\n"
				case "journal_drift":
					j.UpdatedUnix++
					raw,err:=control.EncodeCapabilityJournal(j);if err!=nil{return err}
					return os.WriteFile(r.Controller.Journal.Path,raw,0600)
				}
				return nil
			})
			if err==nil{t.Fatal("unsafe clear admitted")}
			current,err:=r.Controller.Journal.LoadCapability();if err!=nil||current==nil{t.Fatal("journal lost",err)}
			if name!="journal_drift"&&capabilitySimFingerprint(t,r)!=d{t.Fatal("journal changed")}
		})
	}
}
