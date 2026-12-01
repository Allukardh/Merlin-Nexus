package health

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type TargetEvidence struct {
	Target string `json:"target"`
	RouteVerified bool `json:"route_verified"`
	Stats *probe.PingStats `json:"stats,omitempty"`
	Issue string `json:"issue,omitempty"`
}
type FamilyEvidence struct {
	Interface string `json:"interface"`
	Metric routing.Family `json:"metric"`
	AllICMPLost bool `json:"all_icmp_lost"`
	TCP []TCPObservation `json:"tcp,omitempty"`
	Targets []TargetEvidence `json:"targets"`
	Issue string `json:"issue,omitempty"`
}
type PathEvidence struct {
	Name string `json:"name"`
	IPv4 FamilyEvidence `json:"ipv4"`
	IPv6 FamilyEvidence `json:"ipv6"`
}
type Result struct {
	StartedAt int64 `json:"started_at"`
	FinishedAt int64 `json:"finished_at"`
	IntentFingerprint string `json:"intent_fingerprint"`
	Evidence []PathEvidence `json:"evidence"`
	Measurements []routing.Measurement `json:"measurements"`
	Ranking []decision.Path `json:"ranking"`
	ApplyEnabled bool `json:"apply_enabled"`
	Note string `json:"note"`
}

func routeMatches(output, iface string) bool {
	f := strings.Fields(output)
	if len(f) == 0 || f[0] == "unreachable" || f[0] == "blackhole" || f[0] == "prohibit" || f[0] == "throw" { return false }
	count := 0
	for i:=0;i+1<len(f);i++ {
		if f[i]=="dev" {
			if f[i+1]!=iface { return false }
			count++
		}
	}
	return count==1
}

// Family verifies a router-originated route-get with oif before sending a
// bounded ICMP probe bound to that interface. This is a diagnostic, not proof
// of forwarded client egress. Missing evidence stays unknown.
func Family(ctx context.Context, runner systemio.Runner, routes discovery.Routes, family string, targets []string, count, timeout int) FamilyEvidence {
	out := FamilyEvidence{Interface:routes.Interface, Metric:routing.Family{Health:decision.Unknown}}
	if !routes.ReadOK || !routes.Coverage && (family!="-6"||!routes.PolicyCoverage()) || routes.Interface=="" {
		out.Issue="route coverage not established"
		return out
	}
	command := "ping"
	if family=="-6" { command="ping6" }
	valid, replies := 0,0
	var latency,jitter,loss float64
	for _, target := range targets {
		ev:=TargetEvidence{Target:target}
		raw,err:=runner.Run(ctx,"ip",family,"route","get",target,"oif",routes.Interface)
		if err!=nil || !routeMatches(raw,routes.Interface) {
			ev.Issue="bound route not established"
			out.Targets=append(out.Targets,ev)
			continue
		}
		ev.RouteVerified=true
		raw,runErr:=runner.Run(ctx,command,"-I",routes.Interface,"-c",strconv.Itoa(count),"-W",strconv.Itoa(timeout),target)
		stats,err:=probe.Observation(raw)
		if err!=nil || ctx.Err()!=nil {
			ev.Issue="ICMP observation incomplete"
			if runErr!=nil { ev.Issue+=": "+runErr.Error() }
			out.Targets=append(out.Targets,ev)
			continue
		}
		stats.Target=target
		ev.Stats=&stats
		valid++
		loss+=stats.LossPercent
		if stats.LossPercent<100 {
			replies++
			latency+=stats.AvgMS
			if j:=stats.JitterMS(); j>jitter { jitter=j }
		}
		out.Targets=append(out.Targets,ev)
	}
	if valid!=len(targets) || valid==0 {
		out.Issue="incomplete multi-target evidence"
		return out
	}
	out.Metric.LossPct=loss/float64(valid)
	if replies==0 {
		// ICMP loss alone is insufficient to bypass cooldown as a hard
		// outage; a future corroborating probe must prove that.
		out.AllICMPLost=true
		out.Issue="all ICMP lost; outage not independently corroborated"
		return out
	}
	out.Metric.Health=decision.Up
	out.Metric.AvgMS=latency/float64(replies)
	out.Metric.Jitter=jitter
	return out
}

// Measure is read-only (except sending probes), sequential and bounded by
// the caller context. No routing locks are held and no device decisions apply.
func Measure(ctx context.Context, runner systemio.Runner, p config.AdaptiveProfile, s discovery.Snapshot, clock func() time.Time) (Result,error) {
	out:=Result{IntentFingerprint:s.IntentFingerprint,StartedAt:clock().Unix(),Note:"preview only; router-originated ICMP evidence, not forwarded-client validation or a live decision"}
	if err:=p.Validate();err!=nil { return out,err }
	if !s.ObservationComplete || s.IntentFingerprint=="" { return out,fmt.Errorf("incomplete discovery") }
	add:=func(name string,v4,v6 discovery.Routes,hs int64,hsRead bool){
		a:=Family(ctx,runner,v4,"-4",p.Policy.Targets,p.Policy.PingCount,p.Policy.PingTimeoutSec)
		b:=Family(ctx,runner,v6,"-6",p.TargetsIPv6,p.Policy.PingCount,p.Policy.PingTimeoutSec)
		out.Evidence=append(out.Evidence,PathEvidence{Name:name,IPv4:a,IPv6:b})
		m:=routing.Measurement{Name:name,IPv4:a.Metric,IPv6:b.Metric}
		if name!="wan" && hsRead && hs>0 && clock().Unix()>=hs {
			age:=clock().Unix()-hs
			m.HandshakeAgeSec=&age
		}
		out.Measurements=append(out.Measurements,m)
	}
	add("wan",s.WAN4,s.WAN6,0,false)
	for _,t:=range s.Tunnels {
		if ctx.Err()!=nil { return out,ctx.Err() }
		add(t.Name,t.IPv4,t.IPv6,t.HandshakeUnix,t.HandshakeRead)
	}
	if ctx.Err()!=nil { return out,ctx.Err() }
	out.FinishedAt=clock().Unix()
	plan,err:=routing.Build(p,routing.Input{NowUnix:out.FinishedAt,Paths:out.Measurements})
	if err!=nil { return out,err }
	out.Ranking=plan.Ranking
	return out,nil
}
