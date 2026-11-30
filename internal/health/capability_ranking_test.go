package health

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func TestFreshCapabilityRankingRetainsIPv4DuringMissingWAN6(t *testing.T){
	p,s,current:=wanTCPFixture(t)
	no6:=discovery.Routes{ReadOK:true,Raw:"2001:db8:1::/64 dev br0 proto kernel"}
	s.Snapshot.WAN6=no6;current.WAN6=no6
	f:=routing.Family{Health:decision.Up,AvgMS:20}
	s.Result.Measurements=[]routing.Measurement{{Name:"wan",IPv4:f,IPv6:routing.Family{Health:decision.Unknown}}}
	a:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,ClientIPv6:decision.Down}
	got,e:=FreshCapabilityRanking(p,s,current,130,0,300,a)
	old,e2:=FreshRanking(p,s,current,130,0,300,nil)
	if e!=nil||e2!=nil||len(got)!=1||got[0].Health!=decision.Up||old[0].Health!=decision.Unknown{t.Fatal(got,old,e,e2)}
	current.WAN4.Raw="default via 192.0.2.1 dev ppp0"
	if got,e=FreshCapabilityRanking(p,s,current,130,0,300,a);e==nil||got!=nil{t.Fatal("drift accepted",got,e)}
	current.WAN4=s.Snapshot.WAN4
	a=decision.WANAssessment{Candidate:decision.WANDualCandidate,IPv4:decision.Up,IPv6:decision.Up,ClientIPv6:decision.Up}
	if got,e=FreshCapabilityRanking(p,s,current,130,0,300,a);e==nil||got!=nil{t.Fatal("absent IPv6 accepted",got,e)}
}
