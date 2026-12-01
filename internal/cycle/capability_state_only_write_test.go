package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func capabilityStateWriteFixture(t *testing.T)(CapabilityRecoveryReader,[]byte,[]byte,[]byte,runtime.CapabilityRecord){
	t.Helper()
	j:=capabilityJournalFixture(t)
	r,_,_:=capabilityReaderFixture(t,j,true)
	if e:=os.Remove(r.Controller.Journal.Path);e!=nil{t.Fatal(e)}
	old,e:=runtime.DecodeCapabilityRecord(j.After);if e!=nil{t.Fatal(e)}
	d,e:=runtime.CapabilityRecordDigest(old);if e!=nil{t.Fatal(e)}
	states:=map[string]decision.AdaptiveState{}
	for ip,v:=range old.Decisions{v.WANGoodVPNRuns=1;states[ip]=v}
	raw,e:=runtime.EncodeCapabilityTransition(runtime.CapabilityTransitionRequest{
		Binding:runtime.CapabilityBinding{BootID:old.BootID,IntentFingerprint:old.IntentFingerprint,ProfileFingerprint:old.ProfileFingerprint,BeforeDigest:d,LastSampleUnix:old.LastSampleUnix,SampleUnix:old.CommittedUnix+5,PreparedUnix:old.CommittedUnix+6},
		Before:old.Input,After:old.Input,LAN:old.LAN,Prior:old.Ledger,Decisions:states,
	})
	if e!=nil{t.Fatal(e)}
	next,e:=runtime.PrepareCapabilityStateOnly(old,raw);if e!=nil{t.Fatal(e)}
	after,e:=runtime.EncodeCapabilityRecord(next);if e!=nil{t.Fatal(e)}
	return r,j.After,raw,after,next
}

func TestCapabilityStateOnlyWriteInterruptions(t *testing.T){
	for _,fault:=range []string{"none","before_replace","after_replace"}{
		t.Run(fault,func(t *testing.T){
			r,prior,env,after,next:=capabilityStateWriteFixture(t)
			lock,e:=runlock.Acquire(r.Controller.LockPath);if e!=nil{t.Fatal(e)};defer lock.Release()
			n:=next.CommittedUnix+1
			audit:=func(_ context.Context,d,ed string)(capabilityStateOnlyEvidence,error){
				return capabilityStateOnlyEvidence{CommittedDigest:d,EnvelopeDigest:ed,BootID:next.BootID,IntentFingerprint:next.IntentFingerprint,ProfileFingerprint:next.ProfileFingerprint,ObservedUnix:n,ScopeComplete:true,PolicyExact:true,PathSafe:true,ContainmentSafe:true},nil
			}
			injected:=errors.New("simulated state-only interruption")
			e=persistCapabilityStateOnlyLocked(context.Background(),r,prior,env,audit,func()int64{return n},10,func(at string)error{if at==fault{return injected};return nil})
			if fault=="none"&&e!=nil||fault!="none"&&!errors.Is(e,injected){t.Fatal(e)}
			got,e:=os.ReadFile(r.Committed.Path);if e!=nil{t.Fatal(e)}
			want:=after;if fault=="before_replace"{want=prior}
			if !bytes.Equal(got,want){t.Fatal("wrong interruption boundary")}
			calls:=0
			e=persistCapabilityStateOnlyLocked(context.Background(),r,prior,env,audit,func()int64{return n},10,func(string)error{calls++;return nil})
			if e!=nil{t.Fatal(e)}
			if fault!="before_replace"&&calls!=0{t.Fatal("rewrote exact successor")}
			got,e=os.ReadFile(r.Committed.Path)
			if e!=nil||!bytes.Equal(got,after)||capabilityJournalAbsent(r.Controller.Journal.Path)!=nil{t.Fatal("state-only retry changed evidence",e)}
		})
	}
}

func TestCapabilityStateOnlyWriteRefusesUnsafeEvidence(t *testing.T){
	for _,name:=range []string{"journal","journal_appears","scope","policy","path","containment","identity","digest","stale","future","clock","drift","callback_error"}{
		t.Run(name,func(t *testing.T){
			r,prior,env,_,next:=capabilityStateWriteFixture(t)
			lock,e:=runlock.Acquire(r.Controller.LockPath);if e!=nil{t.Fatal(e)};defer lock.Release()
			n:=next.CommittedUnix+1
			calls:=0
			if name=="journal"{if e=os.WriteFile(r.Controller.Journal.Path,[]byte("{}"),0600);e!=nil{t.Fatal(e)}}
			audit:=func(_ context.Context,d,ed string)(capabilityStateOnlyEvidence,error){
				calls++
				v:=capabilityStateOnlyEvidence{CommittedDigest:d,EnvelopeDigest:ed,BootID:next.BootID,IntentFingerprint:next.IntentFingerprint,ProfileFingerprint:next.ProfileFingerprint,ObservedUnix:n,ScopeComplete:true,PolicyExact:true,PathSafe:true,ContainmentSafe:true}
				switch name{
				case "scope":v.ScopeComplete=false
				case "policy":v.PolicyExact=false
				case "path":v.PathSafe=false
				case "containment":v.ContainmentSafe=false
				case "identity":v.BootID=""
				case "digest":v.EnvelopeDigest="wrong"
				case "stale":v.ObservedUnix=next.CommittedUnix-1
				case "future":v.ObservedUnix=n+1
				case "clock":n--
				case "journal_appears":if calls==2{if e:=os.WriteFile(r.Controller.Journal.Path,[]byte("{}"),0600);e!=nil{return v,e}}
				case "drift":if calls==2{if e:=os.WriteFile(r.Committed.Path,[]byte("{}"),0600);e!=nil{return v,e}}
				case "callback_error":return v,errors.New("unavailable audit")
				}
				return v,nil
			}
			if e=persistCapabilityStateOnlyLocked(context.Background(),r,prior,env,audit,func()int64{return n},10,nil);e==nil{t.Fatal("unsafe state-only write admitted")}
			got,e:=os.ReadFile(r.Committed.Path);if e!=nil{t.Fatal(e)}
			if name=="drift"{prior=[]byte("{}")}
			if !bytes.Equal(got,prior){t.Fatal("overwrote evidence")}
			if name=="journal"||name=="journal_appears"{b,e:=os.ReadFile(r.Controller.Journal.Path);if e!=nil||!bytes.Equal(b,[]byte("{}")){t.Fatal("journal overwritten",e)}}
		})
	}
}
