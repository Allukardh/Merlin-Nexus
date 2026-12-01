package cycle

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"reflect"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestCapabilityCyclePlanBindsExactCommittedPolicy(t *testing.T){
	for _,contained:=range []bool{false,true}{
		j,_,p,_,_:=capabilityNativeFixture(t,contained)
		b,a,s,v:=wanFamilyWindowFixture(t,contained)
		raw:=j.Before
		if contained{raw=j.After}else{
			v.ClientIPv6=decision.WANFamilyEvidence{Health:decision.Down,PathVerified:true}
		}
		up:=routing.Family{Health:decision.Up,AvgMS:20}
		v6:=up
		if contained{v6=routing.Family{Health:decision.Unknown}}
		age:=int64(30)
		s.Result.Measurements=[]routing.Measurement{
			{Name:"wan",IPv4:up,IPv6:v6},
			{Name:"wgc2",IPv4:up,IPv6:up,HandshakeAgeSec:&age},
		}
		policy:=decision.WANRecoveryPolicy{AllowIPv4Only:true,RecoverySamples:2,MaxAgeSec:60,MaxGapSec:30}
		got,e:=prepareCapabilityCycleWindow(p,policy,raw,b,a,s,&v,220,capabilityCycleHistory{})
		if e!=nil{t.Fatal(e)}
		env,e:=runtime.DecodeCapabilityTransition(got.Envelope)
		if e!=nil{t.Fatal(e)}
		prior,e:=decodeCapabilityCyclePrior(raw);if e!=nil{t.Fatal(e)}
		if !contained{
			var pretty bytes.Buffer
			if e=json.Indent(&pretty,raw,"","  ");e!=nil{t.Fatal(e)}
			formatted:=append(pretty.Bytes(),'\n')
			other,e:=prepareCapabilityCycleWindow(p,policy,formatted,b,a,s,&v,220,capabilityCycleHistory{})
			if e!=nil||!bytes.Equal(other.Envelope,got.Envelope)||!reflect.DeepEqual(other.GuardedJournal,got.GuardedJournal){t.Fatal("legacy Store.Save encoding differs",e)}
			if got.GuardedJournal==nil{t.Fatal("missing guarded journal proposal")}
			// The existing documentary writer accepts the exact legacy file
			// bytes through its validated canonical-equivalence reader.
			r,d,_:=capabilityReaderFixture(t,*got.GuardedJournal,false)
			actual,e:=os.ReadFile(r.Committed.Path);if e!=nil||!bytes.Equal(actual,formatted){t.Fatal("legacy fixture encoding differs",e)}
			if e=os.Remove(r.Controller.Journal.Path);e!=nil{t.Fatal(e)}
			published,e:=createCapabilityJournalFile(context.Background(),r,*got.GuardedJournal,d)
			if e!=nil||!reflect.DeepEqual(published,*got.GuardedJournal){t.Fatal("plan journal creation differs",e)}
			if _,e=createCapabilityJournalFile(context.Background(),r,published,d);e==nil{t.Fatal("existing journal replaced")}
			after,e:=os.ReadFile(r.Committed.Path);if e!=nil||!bytes.Equal(after,actual){t.Fatal("committed bytes changed",e)}
			st,e:=runtime.DecodeCapabilityRecord(published.After);if e!=nil||st.Input.Devices[0].IPv6!=routing.IPv6Contain||st.Input.Devices[1].Destination!="wgc2"||st.LastSampleUnix!=210{t.Fatal(st,e)}
			if len(published.Firewall.After.AffectedMACs)!=1||len(published.Stages)!=0||len(published.Guards)!=0||published.Phase!="capability_prepare"{t.Fatal("not a pristine scoped proposal")}
			d2,e:=control.CapabilityJournalFingerprint(published);if e!=nil||d2!=d{t.Fatal("journal digest changed",e)}
		}
		if env.Request.Binding.BeforeDigest!=prior.digest||env.Request.Binding.LastSampleUnix!=prior.sample||got.Assessment.Candidate!=decision.WANIPv4Candidate{t.Fatal(got,env.Request.Binding)}
		want:="guarded_change";if contained{want="no_policy_change"
			if got.GuardedJournal!=nil{t.Fatal("unchanged policy has journal proposal")}
			r,e:=runtime.DecodeCapabilityRecord(got.StateOnlyAfter);if e!=nil||r.LastSampleUnix!=210||r.CommittedUnix!=220||r.Slot!="B"{t.Fatal(r,e)}
		}else if got.StateOnlyAfter!=nil{t.Fatal("guarded change has state-only successor")}
		if env.Preview.Action!=want||len(got.Selection.Desired.Devices)!=2||got.Selection.Desired.Devices[0].IPv6!=routing.IPv6Contain||got.Selection.Desired.Devices[1].Destination!="wgc2"{t.Fatal(env.Preview.Action,got.Selection)}
		// A mismatched sample/record identity cannot produce an envelope.
		for _,name:=range []string{"boot","intent","replay","noncanonical","base"}{
			bad:=append([]byte(nil),raw...)
			bb,aa,ss:=b,a,s
			switch name{
			case "boot":aa.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "intent":aa.snapshot.IntentFingerprint="wrong"
			case "replay":ss.Result.FinishedAt=prior.sample
			case "noncanonical":bad=append(bad[:len(bad)-1],[]byte(",\"unexpected\":true}")...)
			case "base":
				aa.snapshot.Inventory.Hosts=append(aa.snapshot.Inventory.Hosts[:0:0],aa.snapshot.Inventory.Hosts...)
				aa.snapshot.Inventory.Hosts[0].Interface="wgc5"
			}
			if out,e:=prepareCapabilityCycleWindow(p,policy,bad,bb,aa,ss,&v,220,capabilityCycleHistory{});e==nil||out.Envelope!=nil||out.GuardedJournal!=nil||out.StateOnlyAfter!=nil{t.Fatal(name,out,e)}
		}
		// Verify prior bytes were not changed in the pure planning path.
		if contained{var r runtime.CapabilityRecord;if e=json.Unmarshal(raw,&r);e!=nil||r.Input.Devices[0].IPv6!=routing.IPv6Contain{t.Fatal(r,e)}}else{var r runtime.Record;if e=json.Unmarshal(raw,&r);e!=nil||r.LastSampleUnix!=prior.sample{t.Fatal(r,e)}}
	}
}
