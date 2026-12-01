package cycle

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestNativeGuardedPersistenceAndRetirementBinding(t *testing.T){
	for _,name:=range []string{"valid","missing_proof","wrong_store","wrong_journal","proof_drift","unsafe_path","unsafe_containment","wrong_route"}{
		t.Run(name,func(t *testing.T){
			j,g,p,f,_:=capabilityNativeFixture(t,true)
			j=capabilityAdvancePhase(t,j,"capability_verify")
			j=capabilityAdvancePhase(t,j,"capability_persist")
			r,d,_:=capabilityReaderFixture(t,j,false)
			g.Store=r.Committed
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev ppp0 table main"
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev wgc2 table wgc2"
			f.values["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x20000"]="2606:4700:4700::1111 dev wgc2 table wgc2"
			prior,err:=os.ReadFile(r.Committed.Path);if err!=nil{t.Fatal(err)}
			v:=capabilityAuditEvidence(t,j,d,"after");v.ObservedUnix=195
			calls:=0
			var independent CapabilityIndependentReader=func(context.Context,string,string)(CapabilityIndependentEvidence,error){
				calls++
				if name=="proof_drift"&&calls==2{f.raw[2]+="-A FORWARD -j DROP\n"}
				return v,nil
			}
			switch name{
			case "missing_proof":independent=nil
			case "wrong_store":g.Store.Path+=".other"
			case "wrong_journal":d="wrong"
			case "unsafe_path":v.PathSafe=false
			case "unsafe_containment":v.ContainmentSafe=false
			case "wrong_route":f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev ppp0"
			}
			lock,err:=runlock.Acquire(r.Controller.LockPath);if err!=nil{t.Fatal(err)};defer lock.Release()
			ctx:=context.Background()
			err=g.persistNativeCapabilityCommittedLocked(ctx,r,p,d,"1.1.1.1","2606:4700:4700::1111",independent,10,nil)
			got,readErr:=os.ReadFile(r.Committed.Path);if readErr!=nil{t.Fatal(readErr)}
			if name!="valid"{
				if err==nil||!bytes.Equal(got,prior){t.Fatal("unsafe guarded write",err)}
				return
			}
			if err!=nil||!bytes.Equal(got,j.After)||calls!=3||f.discoveries!=6{t.Fatal(err,calls,f.discoveries)}
			if err=g.requireNativeCapabilityRetirementLocked(ctx,r,p,d,"1.1.1.1","2606:4700:4700::1111",independent,10);err!=nil{t.Fatal(err)}
			if calls!=4||f.discoveries!=8||capabilitySimFingerprint(t,r)!=d{t.Fatal("retirement audit mutated journal or wrong budget")}
			v.ContainmentSafe=false
			if err=g.requireNativeCapabilityRetirementLocked(ctx,r,p,d,"1.1.1.1","2606:4700:4700::1111",independent,10);err==nil{t.Fatal("cached retirement admission")}
		})
	}
}
