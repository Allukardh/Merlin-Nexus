package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestCapabilityCommittedWriteExactAndInterrupted(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		for _,fault:=range []string{"none","before_replace","after_replace"}{
			j:=capabilityPersistFixture(t,false,recovery)
			r,d,_:=capabilityReaderFixture(t,j,false)
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,true,true,true)}
			v:=capabilityAuditEvidence(t,j,d,"after")
			independent:=func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil}
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)}
			injected:=errors.New("simulated commit interruption")
			write:=func()error{return persistCapabilityCommittedLocked(context.Background(),r,d,f,"1.1.1.1","2606:4700:4700::1111",independent,func()int64{return v.ObservedUnix},10,func(at string)error{if at==fault{return injected};return nil})}
			err=write()
			if fault=="none"&&err!=nil||fault!="none"&&!errors.Is(err,injected){t.Fatalf("%s: %v",fault,err)}
			raw,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			want:=[]byte(j.After);if fault=="before_replace"{want=prior}
			if !bytes.Equal(raw,want){t.Fatal("wrong commit boundary",fault)}
			if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal advanced during commit")}
			fault="none"
			if err=write();err!=nil{t.Fatal("explicit reobservation failed",err)}
			raw,err=os.ReadFile(r.Committed.Path);if err!=nil||!bytes.Equal(raw,j.After){t.Fatal("wrong successor",err)}
			if err=lock.Release();err!=nil{t.Fatal(err)}
		}
	}
}
func TestCapabilityCommittedWriteRejectsUnsafeEvidence(t *testing.T){
	for _,name:=range []string{"scope","path","containment","identity","stale","route","digest","side","guard","journal_phase","drift","committed_drift"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityPersistFixture(t,false,false)
			if name=="journal_phase"{j=capabilityAdvancePhase(t,capabilityAdvanceGuarded(t,capabilityJournalFixture(t)),"capability_apply")}
			r,d,_:=capabilityReaderFixture(t,j,false)
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,true,true,true)}
			v:=capabilityAuditEvidence(t,j,d,"after")
			switch name{
			case "scope":v.ScopeComplete=false
			case "path":v.PathSafe=false
			case "containment":v.ContainmentSafe=false
			case "identity":v.BootID=""
			case "stale":v.ObservedUnix=j.UpdatedUnix-1
			case "route":f.wrongRoute=true
			case "digest":v.JournalFingerprint="wrong"
			case "side":v.ActiveSide="before"
			case "guard":f.capabilityKernelFake=capabilityKernelFixture(j,true,false,true)
			}
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
			calls:=0
			err=persistCapabilityCommittedLocked(context.Background(),r,d,f,"1.1.1.1","",func(context.Context,string,string)(CapabilityIndependentEvidence,error){
				calls++
				if name=="drift"&&calls==2{f.raw[2]+="-A FORWARD -j DROP\n"}
				if name=="committed_drift"&&calls==2{if err:=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);err!=nil{return v,err}}
				return v,nil
			},func()int64{return j.UpdatedUnix+1},10,nil)
			if err==nil{t.Fatal("unsafe write admitted")}
			raw,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			if name=="committed_drift"{prior=[]byte("{}")}
			if !bytes.Equal(raw,prior){t.Fatal("evidence overwritten")}
			if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal modified")}
		})
	}
}
