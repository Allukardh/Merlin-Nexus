package cycle

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

type capabilityAuditFake struct{
	*capabilityKernelFake
	wrongRoute bool
}
func(f *capabilityAuditFake)Run(ctx context.Context,n string,args ...string)(string,error){
	key:=n+" "+strings.Join(args," ")
	switch {
	case key=="ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0":
		if f.wrongRoute{return "1.1.1.1 dev wgc1 table wgc1",nil}
		return "1.1.1.1 dev ppp0",nil
	case key=="ip -6 neigh show dev br0":
		return "2001:db8:1::10 lladdr 02:00:00:00:00:10 REACHABLE",nil
	case strings.HasPrefix(key,"ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::10 iif br0 mark "):
		return "2606:4700:4700::1111 dev ppp0",nil
	default:
		return f.capabilityKernelFake.Run(ctx,n,args...)
	}
}
func capabilityAuditEvidence(t *testing.T,j control.CapabilityJournal,d,side string)CapabilityIndependentEvidence{
	t.Helper()
	e,err:=runtime.DecodeCapabilityTransition(j.Envelope)
	if err!=nil{t.Fatal(err)}
	return CapabilityIndependentEvidence{JournalFingerprint:d,ActiveSide:side,BootID:j.Identity.BootID,
		IntentFingerprint:e.Request.Binding.IntentFingerprint,ProfileFingerprint:e.Request.Binding.ProfileFingerprint,
		ObservedUnix:j.UpdatedUnix+1,ScopeComplete:true,PathSafe:true,ContainmentSafe:true}
}
func TestCapabilityIntegratedAuditBeforeAndAfter(t *testing.T){
	for _,after:=range []bool{false,true}{
		t.Run(fmt.Sprint(after),func(t *testing.T){
			j:=capabilityJournalFixture(t)
			side,want:="before","verify_detached_cancellation"
			if after{
				j=capabilityAdvanceGuarded(t,j)
				for _,phase:=range []string{"capability_apply","capability_verify","capability_persist"}{j=capabilityAdvancePhase(t,j,phase)}
				side,want="after","verify_after_release"
			}
			r,d,_:=capabilityReaderFixture(t,j,after)
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,after,after,after)}
			v:=capabilityAuditEvidence(t,j,d,side)
			got,err:=r.ObserveIntegrated(context.Background(),d,f,"1.1.1.1","2606:4700:4700::1111",func(_ context.Context,digest,active string)(CapabilityIndependentEvidence,error){
				if digest!=d||active!=side{t.Fatal("wrong observation scope")}
				return v,nil
			},v.ObservedUnix,10)
			if err!=nil||got.Advice!=want||f.calls!=20{t.Fatalf("%+v / %v calls %d",got,err,f.calls)}
		})
	}
}
func TestCapabilityIntegratedAuditRefusesMissingOrChangedEvidence(t *testing.T){
	for _,name:=range []string{"scope","path","containment","identity","stale","route","digest","side","kernel_drift","native_drift","route_drift","callback_error","canceled"}{
		t.Run(name,func(t *testing.T){
			j:=capabilityAdvanceGuarded(t,capabilityJournalFixture(t))
			for _,phase:=range []string{"capability_apply","capability_verify","capability_persist"}{j=capabilityAdvancePhase(t,j,phase)}
			r,d,_:=capabilityReaderFixture(t,j,true)
			f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,true,true,true)}
			v:=capabilityAuditEvidence(t,j,d,"after")
			ctx,cancel:=context.WithCancel(context.Background());defer cancel()
			switch name{
			case "scope":v.ScopeComplete=false
			case "path":v.PathSafe=false
			case "containment":v.ContainmentSafe=false
			case "identity":v.BootID=""
			case "stale":v.ObservedUnix=j.UpdatedUnix-1
			case "route":f.wrongRoute=true
			case "digest":v.JournalFingerprint="wrong"
			case "side":v.ActiveSide="before"
			case "canceled":cancel()
			}
			got,err:=r.ObserveIntegrated(ctx,d,f,"1.1.1.1","",func(_ context.Context,_,_ string)(CapabilityIndependentEvidence,error){
				switch name{
				case "kernel_drift":f.raw[2]+="-N NXUNKNOWN\n"
				case "native_drift":f.raw[2]+="-A FORWARD -j DROP\n"
				case "route_drift":f.wrongRoute=true
				case "callback_error":return v,fmt.Errorf("independent evidence unavailable")
				}
				return v,nil
			},j.UpdatedUnix+1,10)
			if err==nil&&got.Advice!="hold_for_review"{t.Fatalf("unsafe advice %+v",got)}
			if err!=nil&&got.Advice!=""{t.Fatalf("error with advice %+v / %v",got,err)}
		})
	}
}
func TestCapabilityIntegratedAuditDoesNotInferInactiveRollbackSafety(t *testing.T){
	j:=capabilityAdvanceGuarded(t,capabilityJournalFixture(t))
	j=capabilityAdvancePhase(t,j,"capability_apply")
	r,d,_:=capabilityReaderFixture(t,j,false)
	f:=&capabilityAuditFake{capabilityKernelFake:capabilityKernelFixture(j,true,true,true)}
	v:=capabilityAuditEvidence(t,j,d,"after")
	got,err:=r.ObserveIntegrated(context.Background(),d,f,"1.1.1.1","",func(context.Context,string,string)(CapabilityIndependentEvidence,error){return v,nil},v.ObservedUnix,10)
	if err!=nil||got.Advice!="hold_for_review"{t.Fatalf("%+v / %v",got,err)}
}
