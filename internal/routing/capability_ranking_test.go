package routing

import (
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
)

func TestCapabilityRankingSharesScoringWithoutFabricatedFamily(t *testing.T){
	p,_:=config.Adaptive("balanced")
	wan:=path("wan",decision.Up,20)
	wan.IPv6=Family{Health:decision.Down}
	vpn:=path("wgc1",decision.Up,40)
	vpn.IPv6.AvgMS=80
	paths:=[]Measurement{wan,vpn}
	degraded:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,IPv6:decision.Down}
	got,e:=BuildCapabilityRanking(p,100,paths,degraded)
	legacy,e2:=Build(p,Input{NowUnix:100,Paths:paths})
	if e!=nil||e2!=nil||len(got)!=2||got[0].Name!="wan"||got[0].Health!=decision.Up||got[0].Score!=20||got[1]!=legacy.Ranking[0]||legacy.Ranking[1].Health!=decision.Down{t.Fatal(got,legacy,e,e2)}
	if paths[0].IPv6.Health!=decision.Down{t.Fatal("fabricated IPv6 health")}
	paths[0].IPv6=Family{Health:decision.Up,AvgMS:70}
	dual:=decision.WANAssessment{Candidate:decision.WANDualCandidate,IPv4:decision.Up,IPv6:decision.Up,ClientIPv6:decision.Up}
	got,e=BuildCapabilityRanking(p,100,paths,dual)
	legacy,e2=Build(p,Input{NowUnix:100,Paths:paths})
	if e!=nil||e2!=nil||len(got)!=2||got[0]!=legacy.Ranking[0]||got[1]!=legacy.Ranking[1]{t.Fatal(got,legacy,e,e2)}
}
func TestCapabilityRankingRefusesUnverifiedOrUnscoredWAN(t *testing.T){
	p,_:=config.Adaptive("balanced")
	for _,name:=range []string{"unknown","down","inconsistent_degraded","inconsistent_dual","unknown_candidate","missing_ipv4_metric","missing_ipv6_metric","invalid_metric","duplicate"}{
		t.Run(name,func(t *testing.T){
			paths:=[]Measurement{path("wan",decision.Up,20)}
			a:=decision.WANAssessment{Candidate:decision.WANIPv4Candidate,IPv4:decision.Up,IPv6:decision.Down}
			want:=decision.Unknown
			bad:=false
			switch name{
			case "unknown":a.Candidate=decision.WANNoCandidate
			case "down":a.Candidate=decision.WANNoCandidate;a.IPv4=decision.Down;want=decision.Down
			case "inconsistent_degraded":a.IPv6=decision.Unknown;bad=true
			case "inconsistent_dual":a.Candidate=decision.WANDualCandidate;bad=true
			case "unknown_candidate":a.Candidate="invalid";bad=true
			case "missing_ipv4_metric":paths[0].IPv4=Family{Health:decision.Unknown}
			case "missing_ipv6_metric":a=decision.WANAssessment{Candidate:decision.WANDualCandidate,IPv4:decision.Up,IPv6:decision.Up,ClientIPv6:decision.Up};paths[0].IPv6=Family{Health:decision.Unknown}
			case "invalid_metric":paths[0].IPv6.LossPct=101;bad=true
			case "duplicate":paths=append(paths,paths[0]);bad=true
			}
			got,e:=BuildCapabilityRanking(p,100,paths,a)
			if bad{if e==nil||got!=nil{t.Fatal(got,e)};return}
			if e!=nil||len(got)!=1||got[0].Health!=want{t.Fatal(got,e)}
		})
	}
}
