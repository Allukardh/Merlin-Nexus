package cycle

import (
	"context"
	"fmt"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
)

func TestCapabilityRetirementStopsBeforeMutationOnEvidenceLoss(t *testing.T){
	for _,operation:=range []string{"release","cleanup"}{
		t.Run(operation,func(t *testing.T){
			ctx:=context.Background()
			j:=capabilityCleanupFixture(t,false,false)
			if operation=="release"{
				j=capabilityPersistFixture(t,false,false)
				j=capabilityAdvancePhase(t,j,"capability_release_after")
			}
			r,d,_:=capabilityReaderFixture(t,j,true)
			k:=capabilityKernelFixture(j,true,operation=="release",operation=="release")
			audit:=&capabilityAuditFake{capabilityKernelFake:k}
			before:=k.raw
			calls:=0
			gate:=func(cur control.CapabilityJournal,fp string)error{
				calls++
				v:=capabilityAuditEvidence(t,cur,fp,"after")
				if calls>1{v.PathSafe=false}
				return requireCapabilityRetirementEvidenceLocked(ctx,r,fp,audit,"1.1.1.1","",func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil},func()int64{return v.ObservedUnix},10)
			}
			if operation=="release"{
				f:=&capabilityReleaseSim{capabilityKernelFake:k,journal:r.Controller.Journal}
				if _,err:=capabilitySimPersistReleaseWithEvidence(ctx,r,f,d,true,gate);err==nil||f.detaches!=0{t.Fatal("release without evidence",err)}
			}else{
				f:=&capabilityCleanupSim{capabilityKernelFake:k,journal:r.Controller.Journal,chains:capabilityRetiredChains(j)}
				if _,err:=capabilitySimCleanupWithEvidence(ctx,r,f,d,true,gate);err==nil{t.Fatal("cleanup without evidence")}
			}
			if calls!=2||k.raw!=before{t.Fatal("effect after evidence loss",calls)}
			cur,err:=r.Controller.Journal.LoadCapability()
			if err!=nil||cur==nil{t.Fatal("journal lost",err)}
			receipts:=cur.Cleanup;if operation=="release"{receipts=cur.Releases}
			if len(receipts)!=1||receipts[0].Status!="started"{t.Fatal(fmt.Sprintf("incorrect interrupted receipt %+v",receipts))}
		})
	}
}
