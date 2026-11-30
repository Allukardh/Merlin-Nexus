package cycle

import (
	"context"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/health"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
)

func wanFamilyWindowFixture(t *testing.T,missing6 bool)(wanFamilyScope,wanFamilyScope,health.Sample,wanIndependentWindow){
	t.Helper()
	_,g,p,f,_:=capabilityNativeFixture(t,missing6)
	now:=int64(200)
	g.Clock=func()time.Time{return time.Unix(now,0)}
	before,e:=g.readWANFamilyScope(context.Background(),p);if e!=nil{t.Fatal(e)}
	now=220
	after,e:=g.readWANFamilyScope(context.Background(),p);if e!=nil{t.Fatal(e)}
	if before.digest!=after.digest{t.Fatal("stable native scope changed")}
	v4:=health.FamilyEvidence{Interface:"ppp0",TCP:[]health.TCPObservation{
		{Target:"1.1.1.1:443",RouteVerified:true,Status:probe.TCPConnected},
		{Target:"8.8.8.8:443",RouteVerified:true,Status:probe.TCPConnected},
	}}
	v6:=health.FamilyEvidence{Interface:"ppp0",TCP:[]health.TCPObservation{
		{Target:"[2606:4700:4700::1111]:443",RouteVerified:true,Status:probe.TCPConnected},
		{Target:"[2001:4860:4860::8888]:443",RouteVerified:true,Status:probe.TCPConnected},
	}}
	if missing6{v6=health.FamilyEvidence{}}
	s:=health.Sample{Snapshot:before.snapshot,Result:health.Result{IntentFingerprint:before.snapshot.IntentFingerprint,StartedAt:201,FinishedAt:210,Evidence:[]health.PathEvidence{{Name:"wan",IPv4:v4,IPv6:v6}}}}
	up:=decision.WANFamilyEvidence{Health:decision.Up,PathVerified:true}
	proof:=wanIndependentWindow{Scope:after.digest,StartedUnix:201,FinishedUnix:210,IPv4:up,IPv6:up,ClientIPv6:up}
	if missing6{proof.IPv6=decision.WANFamilyEvidence{};proof.ClientIPv6=decision.WANFamilyEvidence{Health:decision.Down,PathVerified:true}}
	if f.discoveries<2{t.Fatal("native reads missing")}
	return before,after,s,proof
}

func TestWANFamilyAssessmentRequiresIndependentWindow(t *testing.T){
	for _,name:=range []string{"healthy","missing_ipv6","router_only","unverified_v4","conflicting_v4","missing_client","wrong_scope","wrong_window","changed_route","changed_boot","expired","replayed","wrong_sample","unverified_failure"}{
		t.Run(name,func(t *testing.T){
			_,_,p,_,_:=capabilityNativeFixture(t,false)
			missing:=name=="missing_ipv6"||name=="unverified_failure"
			b,a,s,v:=wanFamilyWindowFixture(t,missing)
			policy:=decision.WANRecoveryPolicy{AllowIPv4Only:true,RecoverySamples:2,MaxAgeSec:60,MaxGapSec:30}
			now,last:=int64(220),int64(0)
			proof:=&v
			switch name{
			case "router_only":proof=nil
			case "unverified_v4":v.IPv4.PathVerified=false
			case "conflicting_v4":v.IPv4.Health=decision.Down
			case "missing_client":v.ClientIPv6=decision.WANFamilyEvidence{}
			case "wrong_scope":v.Scope="wrong"
			case "wrong_window":v.FinishedUnix--
			case "changed_route":a.snapshot.WAN4.Raw+="\n198.51.100.0/24 dev ppp0"
			case "changed_boot":a.boot="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
			case "expired":now=300
			case "replayed":last=210
			case "wrong_sample":s.Snapshot.ObservedAt--
			case "unverified_failure":v.ClientIPv6.PathVerified=false
			}
			d,got,_,e:=assessWANFamilyWindow(p,policy,b,a,s,proof,now,last,decision.WANRecoveryState{})
			switch name{
			case "healthy":if e!=nil||got.Candidate!=decision.WANNoCandidate||got.RecoveryRuns!=1{t.Fatal(got,e)}
			case "missing_ipv6":if e!=nil||d.IPv6!=decision.Unknown||got.Candidate!=decision.WANIPv4Candidate{t.Fatal(d,got,e)}
			case "wrong_scope","wrong_window","changed_route","changed_boot","expired","replayed","wrong_sample":if e==nil||got.Candidate!=decision.WANNoCandidate{t.Fatal(got,e)}
			default:if e!=nil||got.Candidate!=decision.WANNoCandidate||got.RecoveryRuns!=0||d.IPv4!=decision.Up{t.Fatal(d,got,e)}
			}
		})
	}
}
func TestWANFamilyAssessmentRecoveryHysteresisAndReset(t *testing.T){
	_,_,p,_,_:=capabilityNativeFixture(t,false)
	b,a,s,v:=wanFamilyWindowFixture(t,false)
	policy:=decision.WANRecoveryPolicy{AllowIPv4Only:true,RecoverySamples:2,MaxAgeSec:60,MaxGapSec:30}
	_,first,state,e:=assessWANFamilyWindow(p,policy,b,a,s,&v,220,0,decision.WANRecoveryState{})
	if e!=nil||first.RecoveryRuns!=1{t.Fatal(first,e)}
	shift:=func(){
		b.snapshot.ObservedAt+=20;a.snapshot.ObservedAt+=20
		s.Snapshot=b.snapshot;s.Result.StartedAt+=20;s.Result.FinishedAt+=20
		v.StartedUnix+=20;v.FinishedUnix+=20
	}
	shift()
	_,second,_,e:=assessWANFamilyWindow(p,policy,b,a,s,&v,240,0,state)
	if e!=nil||second.Candidate!=decision.WANDualCandidate{t.Fatal(second,e)}
	_,held,state,e:=assessWANFamilyWindow(p,policy,b,a,s,nil,240,0,state)
	if e!=nil||held.RecoveryRuns!=0||held.Candidate!=decision.WANNoCandidate{t.Fatal(held,e)}
	shift()
	_,next,_,e:=assessWANFamilyWindow(p,policy,b,a,s,&v,260,0,state)
	if e!=nil||next.RecoveryRuns!=1||next.Candidate!=decision.WANNoCandidate{t.Fatal(next,e)}
}
