package routing

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/score"
)

// Measurements here are supplied observations, not kernel discovery.
// Both up measurements must come from the intended path in a future probe adapter.
type Family struct {
	Health  decision.Health `json:"health"`
	AvgMS   float64         `json:"avg_ms"`
	Jitter  float64         `json:"jitter_ms"`
	LossPct float64         `json:"loss_pct"`
}

type Measurement struct {
	Name            string `json:"name"`
	IPv4            Family `json:"ipv4"`
	IPv6            Family `json:"ipv6"`
	HandshakeAgeSec *int64 `json:"handshake_age_sec,omitempty"`
}

type Device struct {
	IP      string                 `json:"ipv4"`
	MAC     string                 `json:"mac"`
	Base    string                 `json:"base"`
	Current string                 `json:"current"`
	State   decision.AdaptiveState `json:"state"`
}

type Input struct {
	NowUnix int64         `json:"now_unix"`
	Paths   []Measurement `json:"paths"`
	Devices []Device      `json:"devices"`
}

type DevicePlan struct {
	IP         string                  `json:"ipv4"`
	MAC        string                  `json:"mac"`
	Base       string                  `json:"base"`
	IPv4Target string                  `json:"ipv4_target"`
	IPv6Target string                  `json:"ipv6_target"`
	Decision   decision.AdaptiveResult `json:"decision"`
}

type Plan struct {
	Profile      string          `json:"profile"`
	Ranking      []decision.Path `json:"ranking"`
	Devices      []DevicePlan    `json:"devices"`
	Simulation   bool            `json:"simulation"`
	ApplyEnabled bool            `json:"apply_enabled"`
}

func validPath(s string) bool {
	return s == "wan" || (len(s) == 4 && strings.HasPrefix(s, "wgc") && s[3] >= '1' && s[3] <= '5')
}

func validMetric(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

func rank(p config.AdaptiveProfile, m Measurement) (decision.Path, error) {
	return rankCapability(p,m,nil)
}

func rankCapability(p config.AdaptiveProfile, m Measurement, wan *decision.WANAssessment) (decision.Path, error) {
	out := decision.Path{Name: m.Name, Health: decision.Unknown}
	for _, f := range []Family{m.IPv4, m.IPv6} {
		if f.Health != decision.Up && f.Health != decision.Down && f.Health != decision.Unknown {
			return out, fmt.Errorf("invalid family health for %s", m.Name)
		}
		if !validMetric(f.AvgMS) || !validMetric(f.Jitter) || !validMetric(f.LossPct) || f.LossPct > 100 ||
			(f.Health == decision.Up && f.LossPct >= 100) {
			return out, fmt.Errorf("invalid metrics for %s", m.Name)
		}
	}
	familyScore := func(f Family) float64 {
		s := score.WAN(f.AvgMS, f.Jitter)
		if m.Name != "wan" {
			s = score.VPN(f.AvgMS, f.Jitter, *m.HandshakeAgeSec, p.Policy.HandshakeMaxAgeSec)
		}
		return s + p.LossPenaltyMS*f.LossPct
	}
	if m.Name=="wan"&&wan!=nil {
		// A capability candidate is not fabricated IPv6 reachability.
		// Unknown or stabilizing WAN is not eligible for a new selection.
		switch wan.Candidate {
		case decision.WANIPv4Candidate:
			if wan.IPv4!=decision.Up||(wan.IPv6!=decision.Down&&wan.ClientIPv6!=decision.Down){return out,fmt.Errorf("inconsistent degraded WAN assessment")}
			if m.IPv4.Health!=decision.Up{return out,nil}
			out.Score=familyScore(m.IPv4)
		case decision.WANDualCandidate:
			if wan.IPv4!=decision.Up||wan.IPv6!=decision.Up||wan.ClientIPv6!=decision.Up{return out,fmt.Errorf("inconsistent dual-stack WAN assessment")}
			if m.IPv4.Health!=decision.Up||m.IPv6.Health!=decision.Up{return out,nil}
			out.Score=math.Max(familyScore(m.IPv4),familyScore(m.IPv6))
		case decision.WANNoCandidate:
			if wan.IPv4==decision.Down{out.Health=decision.Down}
			return out,nil
		default:return out,fmt.Errorf("unknown WAN capability candidate")
		}
		if !validMetric(out.Score){return out,fmt.Errorf("score overflow for %s",m.Name)}
		out.Health=decision.Up
		return out,nil
	}
	if m.IPv4.Health == decision.Down || m.IPv6.Health == decision.Down {
		out.Health = decision.Down
		return out, nil
	}
	if m.IPv4.Health != decision.Up || m.IPv6.Health != decision.Up {
		return out, nil
	}
	if m.Name != "wan" && (m.HandshakeAgeSec == nil || *m.HandshakeAgeSec < 0) {
		return out, nil
	}
	out.Health = decision.Up
	// Initial conservative aggregation: the worse family limits the path.
	out.Score = math.Max(familyScore(m.IPv4), familyScore(m.IPv6))
	if !validMetric(out.Score) {
		return out, fmt.Errorf("score overflow for %s", m.Name)
	}
	return out, nil
}

// BuildCapabilityRanking is an offline ranking of already validated family
// observations, not a policy projection or an admission receipt. It reuses
// metric validation, scoring and sorting without synthesizing IPv6 metrics.
func BuildCapabilityRanking(p config.AdaptiveProfile, now int64, paths []Measurement, wan decision.WANAssessment)([]decision.Path,error){
	out,err:=build(p,Input{NowUnix:now,Paths:paths},&wan)
	if err!=nil{return nil,err}
	return out.Ranking,nil
}

func Build(p config.AdaptiveProfile, in Input) (Plan, error) {
	return build(p,in,nil)
}

func build(p config.AdaptiveProfile, in Input, wan *decision.WANAssessment) (Plan, error) {
	out := Plan{Profile: p.Name, Simulation: true}
	if err := p.Validate(); err != nil {
		return out, err
	}
	if in.NowUnix <= 0 {
		return out, fmt.Errorf("positive now_unix required")
	}
	seen := map[string]bool{}
	for _, m := range in.Paths {
		if !validPath(m.Name) || seen[m.Name] {
			return out, fmt.Errorf("invalid or duplicate path %q", m.Name)
		}
		seen[m.Name] = true
		path, err := rankCapability(p, m, wan)
		if err != nil {
			return out, err
		}
		out.Ranking = append(out.Ranking, path)
	}
	if !seen["wan"] {
		return out, fmt.Errorf("WAN observation required (unknown is explicit)")
	}
	sort.Slice(out.Ranking, func(i, j int) bool {
		a, b := out.Ranking[i], out.Ranking[j]
		if (a.Health == decision.Up) != (b.Health == decision.Up) {
			return a.Health == decision.Up
		}
		if a.Health == decision.Up && a.Score != b.Score {
			return a.Score < b.Score
		}
		return a.Name < b.Name
	})
	ips, macs := map[string]bool{}, map[string]bool{}
	for _, d := range in.Devices {
		ip, err := netip.ParseAddr(d.IP)
		mac, macErr := net.ParseMAC(d.MAC)
		if err != nil || !ip.Is4() || ip.String() != d.IP || macErr != nil || len(mac) != 6 ||
			ips[d.IP] || macs[mac.String()] || !validPath(d.Base) || d.Base == "wan" || !validPath(d.Current) {
			return out, fmt.Errorf("invalid or duplicate managed identity for %q", d.IP)
		}
		ips[d.IP], macs[mac.String()] = true, true
		result := decision.EvaluateAdaptive(p, in.NowUnix, d.Current, d.Base, out.Ranking, d.State)
		out.Devices = append(out.Devices, DevicePlan{
			IP: d.IP, MAC: mac.String(), Base: d.Base, IPv4Target: result.Destination,
			IPv6Target: result.Destination, Decision: result,
		})
	}
	return out, nil
}
