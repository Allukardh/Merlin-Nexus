package cycle

import (
	"bytes"
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestCapabilityCycleHistoryRequiresCommittedSuccessor(t *testing.T){
	j,_,p,_,_:=capabilityNativeFixture(t,true)
	b,a,s,v:=wanFamilyWindowFixture(t,true)
	_,healthy,hs,hv:=wanFamilyWindowFixture(t,false)
	// The contained policy remains active; native WAN6 route and
	// diagnostic evidence are now healthy, as during ISP recovery.
	b.snapshot.WAN6=healthy.snapshot.WAN6
	a.snapshot.WAN6=healthy.snapshot.WAN6
	for _,scope:=range []*wanFamilyScope{&b,&a}{
		d,e:=wanFamilyScopeDigest(scope.boot,scope.profile,scope.snapshot);if e!=nil{t.Fatal(e)}
		scope.digest=d
	}
	s.Snapshot=b.snapshot
	s.Result.Evidence=hs.Result.Evidence
	v=hv;v.Scope=a.digest
	up:=routing.Family{Health:decision.Up,AvgMS:20}
	age:=int64(30)
	s.Result.Measurements=[]routing.Measurement{{Name:"wan",IPv4:up,IPv6:up},{Name:"wgc2",IPv4:up,IPv6:up,HandshakeAgeSec:&age}}
	policy:=decision.WANRecoveryPolicy{AllowIPv4Only:true,RecoverySamples:2,MaxAgeSec:60,MaxGapSec:30}
	first,e:=prepareCapabilityCycleWindow(p,policy,j.After,b,a,s,&v,220,capabilityCycleHistory{})
	if e!=nil||first.Assessment.RecoveryRuns!=1||len(first.StateOnlyAfter)==0{t.Fatal(first,e)}
	r,_,_:=capabilityReaderFixture(t,j,true)
	if e=os.Remove(r.Controller.Journal.Path);e!=nil{t.Fatal(e)}
	lock,e:=runlock.Acquire(r.Controller.LockPath);if e!=nil{t.Fatal(e)};defer lock.Release()
	n:=int64(221)
	audit:=func(_ context.Context,d,ed string)(capabilityStateOnlyEvidence,error){
		return capabilityStateOnlyEvidence{CommittedDigest:d,EnvelopeDigest:ed,BootID:a.boot,IntentFingerprint:a.snapshot.IntentFingerprint,ProfileFingerprint:a.profile,ObservedUnix:n,ScopeComplete:true,PolicyExact:true,PathSafe:true,ContainmentSafe:true},nil
	}
	injected:=errors.New("interrupted")
	for _,fault:=range []string{"before_replace","after_replace"}{
		h,e:=persistCapabilityCycleStateLocked(context.Background(),r,j.After,first,audit,func()int64{return n},60,func(at string)error{if at==fault{return injected};return nil})
		if !errors.Is(e,injected)||h!=(capabilityCycleHistory{}){t.Fatal("history advanced on failed write",h,e)}
	}
	tamper:=first;tamper.StateOnlyAfter=append(append([]byte(nil),first.StateOnlyAfter...),'\n')
	if h,e:=persistCapabilityCycleStateLocked(context.Background(),r,j.After,tamper,audit,func()int64{return n},60,nil);e==nil||h!=(capabilityCycleHistory{}){t.Fatal("tampered proposal accepted",h,e)}
	h,e:=persistCapabilityCycleStateLocked(context.Background(),r,j.After,first,audit,func()int64{return n},60,nil)
	if e!=nil||h.recordDigest==""||h.sample!=210||h.scope!=a.digest{t.Fatal(h,e)}
	raw,e:=os.ReadFile(r.Committed.Path);if e!=nil||!bytes.Equal(raw,first.StateOnlyAfter){t.Fatal(e)}
	b.snapshot.ObservedAt=221;a.snapshot.ObservedAt=240
	s.Snapshot=b.snapshot;s.Result.StartedAt=222;s.Result.FinishedAt=230
	v.StartedUnix=222;v.FinishedUnix=230
	second,e:=prepareCapabilityCycleWindow(p,policy,raw,b,a,s,&v,240,h)
	if e!=nil||second.Assessment.Candidate!=decision.WANDualCandidate||len(second.Selection.Changes)!=1||second.Selection.Desired.Devices[0].IPv6!=routing.IPv6Forward{t.Fatal(second,e)}
	if second.GuardedJournal==nil||second.StateOnlyAfter!=nil{t.Fatal("missing guarded recovery proposal")}
	proposed:=*second.GuardedJournal
	if !bytes.Equal(proposed.Before,raw)||!bytes.Equal(proposed.Envelope,second.Envelope)||len(proposed.Firewall.After.AffectedMACs)!=1||proposed.Phase!="capability_prepare"{t.Fatal("incorrect recovery scope")}
	// Documentary creation only, using the already held lock. No native
	// stage, policy change or claim of verified forwarding.
	digest,e:=control.CapabilityJournalFingerprint(proposed);if e!=nil{t.Fatal(e)}
	published,e:=createCapabilityJournalFileLocked(context.Background(),r,proposed,digest)
	if e!=nil||!reflect.DeepEqual(published,proposed){t.Fatal("recovery journal creation differs",e)}
	unchanged,e:=os.ReadFile(r.Committed.Path);if e!=nil||!bytes.Equal(unchanged,raw){t.Fatal("committed bytes changed",e)}
	next,e:=runtime.DecodeCapabilityRecord(proposed.After);if e!=nil||next.Input.Devices[0].IPv6!=routing.IPv6Forward||next.Input.Devices[1].Destination!="wgc2"||next.LastSampleUnix!=230{t.Fatal(next,e)}
	for _,fault:=range []string{"restart","digest","scope","sample"}{
		bad:=h
		switch fault{
		case "restart":bad=capabilityCycleHistory{}
		case "digest":bad.recordDigest="wrong"
		case "scope":bad.scope="wrong"
		case "sample":bad.sample--
		}
		out,e:=prepareCapabilityCycleWindow(p,policy,raw,b,a,s,&v,240,bad)
		if e!=nil||out.Assessment.RecoveryRuns!=1||out.Assessment.Candidate!=decision.WANNoCandidate||len(out.Selection.Changes)!=0||out.GuardedJournal!=nil{t.Fatal(fault,out,e)}
	}
	if _,e=runtime.DecodeCapabilityRecord(raw);e!=nil{t.Fatal(e)}
}
