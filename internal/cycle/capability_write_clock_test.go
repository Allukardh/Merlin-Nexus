package cycle

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityWriteFreshnessRecheckedBeforeEffect(t *testing.T){
	for _,operation:=range []string{"persist","clear"}{
		for _,fault:=range []string{"slow_audit","expired_before_effect","backward","nil_clock","future_evidence"}{
			t.Run(operation+"_"+fault,func(t *testing.T){
				j:=capabilityPersistFixture(t,false,false)
				f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,true,true,true)}
				if operation=="clear"{j,f=capabilityCompletedFixture(t,false,false)}
				r,d,_:=capabilityReaderFixture(t,j,operation=="clear")
				prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
				v:=capabilityAuditEvidence(t,j,d,"after")
				now:=v.ObservedUnix
				if fault=="future_evidence"{v.ObservedUnix++}
				samples:=0
				clock:=func()int64{
					samples++
					// Two samples per audit; fifth sample immediately
					// before the first irreversible file effect.
					if fault=="expired_before_effect"&&samples==5{now+=11}
					if fault=="backward"&&samples==3{now--}
					return now
				}
				if fault=="nil_clock"{clock=nil}
				ind:=func(context.Context,string,string)(CapabilityIndependentEvidence,error){
					if fault=="slow_audit"{now+=11;v.ObservedUnix=now}
					return v,nil
				}
				lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
				if operation=="persist"{
					err=persistCapabilityCommittedLocked(context.Background(),r,d,f,"1.1.1.1","",ind,clock,10,nil)
				}else{
					err=clearCompletedCapabilityJournalLocked(context.Background(),r,d,f,"1.1.1.1","",ind,clock,10,nil)
				}
				if err==nil{t.Fatal("invalid freshness admitted")}
				if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal changed")}
				raw,err:=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,prior){t.Fatal("committed state changed",err)}
			})
		}
	}
}
