package health

import (
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/probe"
)

// WANRouterTCPDiagnostics preserves independent family observations before
// dual-stack aggregation. It is router-originated diagnostic evidence ONLY:
// not client forwarding, independently witnessed egress, a recovery scope,
// or a decision.WANFamilyEvidence PathVerified receipt.
type WANRouterTCPDiagnostics struct {
	IPv4         decision.Health
	IPv6         decision.Health
	FinishedUnix int64
}

// FreshWANRouterTCP reuses the existing trusted local sample timing/intent
// gate, TCP target checks and corroborated loss. No probes are sent and the
// existing strict dual-stack ranking is unchanged. A family with route drift
// is unknown without invalidating the other family's diagnostic observation.
func FreshWANRouterTCP(p config.AdaptiveProfile, s Sample, current discovery.Snapshot, now, lastSample, maxAge int64) (WANRouterTCPDiagnostics, error) {
	out := WANRouterTCPDiagnostics{IPv4: decision.Unknown, IPv6: decision.Unknown}
	if err := validateFreshSample(p, s, current, now, lastSample, maxAge); err != nil {
		return out, err
	}
	var wan *PathEvidence
	seen := map[string]bool{}
	for i := range s.Result.Evidence {
		v := &s.Result.Evidence[i]
		if seen[v.Name] {
			return out, fmt.Errorf("duplicate path evidence %s", v.Name)
		}
		seen[v.Name] = true
		if v.Name == "wan" {
			wan = v
		}
	}
	if wan == nil {
		return out, fmt.Errorf("WAN path evidence missing")
	}
	classify := func(v4 bool) decision.Health {
		f := evidenceFamily(*wan, v4)
		if !stableFamily(s, current, "wan", v4, f.Interface) {
			return decision.Unknown
		}
		if completeTCP(f, v4, probe.TCPConnected) {
			return decision.Up
		}
		if corroboratedLoss(p, s, current, "wan", v4) {
			return decision.Down
		}
		return decision.Unknown
	}
	out.IPv4, out.IPv6 = classify(true), classify(false)
	out.FinishedUnix = s.Result.FinishedAt
	return out, nil
}
