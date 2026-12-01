package cycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestNativeCapabilityStateOnlyAuditAndPersistence(t *testing.T){
	for _,name:=range []string{"valid","missing_proof","wrong_route","route_drift","native_drift","scope_drift","second_boundary_drift","stale","wrong_store","journal","record_drift","wrong_digest","containment"}{
		t.Run(name,func(t *testing.T){
			j,_,_,_,_:=capabilityNativeFixture(t,true)
			st,g,p,f,_:=committedNativeFixture(t)
			r,_,_:=capabilityReaderFixture(t,j,true)
			if e:=os.Remove(r.Controller.Journal.Path);e!=nil{t.Fatal(e)}
			g.Store=r.Committed
			prior,e:=runtime.EncodeCapabilityRecord(st);if e!=nil{t.Fatal(e)}
			d,e:=runtime.CapabilityRecordDigest(st);if e!=nil{t.Fatal(e)}
			states:=map[string]decision.AdaptiveState{}
			for ip,v:=range st.Decisions{v.WANGoodVPNRuns=1;states[ip]=v}
			env,e:=runtime.EncodeCapabilityTransition(runtime.CapabilityTransitionRequest{
				Binding:runtime.CapabilityBinding{BootID:st.BootID,IntentFingerprint:st.IntentFingerprint,ProfileFingerprint:st.ProfileFingerprint,BeforeDigest:d,LastSampleUnix:st.LastSampleUnix,SampleUnix:190,PreparedUnix:195},
				Before:st.Input,After:st.Input,LAN:st.LAN,Prior:st.Ledger,Decisions:states,
			});if e!=nil{t.Fatal(e)}
			next,e:=runtime.PrepareCapabilityStateOnly(st,env);if e!=nil{t.Fatal(e)}
			after,e:=runtime.EncodeCapabilityRecord(next);if e!=nil{t.Fatal(e)}
			proposal:=capabilityCyclePlan{Envelope:env,StateOnlyAfter:after,scope:"fixture-scope"}
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev ppp0"
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev wgc2 table wgc2"
			for _,c:=range st.Chains{if c.Table=="mangle"{for _,row:=range c.Rules{
				for i,x:=range row{if x=="--set-xmark"&&i+1<len(row)&&strings.Contains(strings.Join(row," "),"02:00:00:00:00:11"){
					mark:=strings.Split(row[i+1],"/")[0]
					f.values["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark "+mark]="2606:4700:4700::1111 dev wgc2 table wgc2"
				}}
			}}}
			// Use canonical projection mark, independent of firewall text format.
			for _,v:=range st.Ledger.IPv6{if v.Table=="wgc2"{f.values[fmt.Sprintf("ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x%x",v.Mark)]="2606:4700:4700::1111 dev wgc2 table wgc2"}}
			if name=="wrong_route"{f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev ppp0"}
			if name=="wrong_store"{g.Store.Path+=".other"}
			if name=="journal"{if e=os.WriteFile(r.Controller.Journal.Path,[]byte("{}"),0600);e!=nil{t.Fatal(e)}}
			lock,e:=runlock.Acquire(r.Controller.LockPath);if e!=nil{t.Fatal(e)};defer lock.Release()
			calls:=0
			proof:=capabilityStateOnlyAudit(func(_ context.Context,actual,ed string)(capabilityStateOnlyEvidence,error){
				calls++
				v:=capabilityStateOnlyEvidence{CommittedDigest:actual,EnvelopeDigest:ed,BootID:st.BootID,IntentFingerprint:st.IntentFingerprint,ProfileFingerprint:st.ProfileFingerprint,ObservedUnix:200,ScopeComplete:true,PolicyExact:true,PathSafe:true,ContainmentSafe:true}
				switch name{
				case "route_drift":f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev ppp0"
				case "native_drift":f.raw[2]+="-A FORWARD -j DROP\n"
				case "scope_drift":f.values["ip -4 route show table main"]+="\n198.51.100.0/24 dev ppp0"
				case "second_boundary_drift":if calls==2{f.raw[2]+="-A FORWARD -j DROP\n"}
				case "stale":v.ObservedUnix=194
				case "wrong_digest":v.EnvelopeDigest="wrong"
				case "containment":v.ContainmentSafe=false
				case "record_drift":if e:=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);e!=nil{return v,e}
				}
				if ed!=fmt.Sprintf("%x",sha256.Sum256(env)){t.Fatal("wrong envelope binding")}
				return v,nil
			})
			if name=="missing_proof"{proof=nil}
			startCommands,startKernel,startDiscoveries:=f.commands,f.calls,f.discoveries
			h,e:=g.persistNativeCapabilityCycleStateLocked(context.Background(),r,p,prior,proposal,"1.1.1.1","2606:4700:4700::1111",proof,60,nil)
			got,readErr:=os.ReadFile(r.Committed.Path);if readErr!=nil{t.Fatal(readErr)}
			if name=="valid"{
				if e!=nil||h.sample!=190||!bytes.Equal(got,after)||calls!=3{t.Fatal(h,e,calls)}
				// Two complete scope boundaries per audit, two kernel captures
				// at each boundary. Three audits (initial, pre/post replace).
				// Fixture: 2 tunnels, 2 devices, 1 routed IPv6 neighbor.
				discoveries:=f.discoveries-startDiscoveries
				kernelCalls:=f.calls-startKernel
				commands:=f.commands-startCommands
				// Discovery itself reads both IP rule families through the
				// same kernel fake. Those reads are already in the total.
				captureCalls:=kernelCalls-2*discoveries
				if discoveries!=6||kernelCalls!=72||captureCalls!=60||commands!=174{
					t.Fatalf("unexpected native command budget: discovery=%d kernel=%d capture=%d total=%d",discoveries,kernelCalls,captureCalls,commands)
				}
			}else{
				if e==nil||h!=(capabilityCycleHistory{}){t.Fatal("unsafe native update admitted",h,e)}
				if name=="record_drift"{prior=[]byte("{}")}
				if !bytes.Equal(got,prior){t.Fatal("unsafe record replacement")}
			}
		})
	}
}
