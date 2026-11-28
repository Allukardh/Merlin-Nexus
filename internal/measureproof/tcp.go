package measureproof

import (
	"net/netip"
	"time"
)

type TCPStatus string

const (
	TCPUnknown TCPStatus = "unknown"
	TCPConnected TCPStatus = "connected"
	TCPRefused TCPStatus = "refused"
	TCPTimeout TCPStatus = "timeout"
)

// TCPObservation is an internal evidence contract, not a deserializer of
// untrusted terminal reports. Its producer must independently verify all
// proof fields against the same cell and environment.
type TCPObservation struct {
	Interface string
	Target netip.AddrPort
	Mark uint32
	EnvironmentID string
	ObservedAt time.Time
	Table TableEvidence
	RouteVerified bool
	SocketVerified bool
	PreflightPassed bool
	PostflightPassed bool
	BaselineRestored bool
	DialInvoked bool
	Status TCPStatus
	ConnectElapsed time.Duration
	ElapsedKnown bool
}

type TCPAssessment struct {
	Status TCPStatus
	// Only successful connection duration is useful as a positive timing
	// observation. Timeout/refused are not latency samples.
	ConnectedElapsed *time.Duration
}

func AssessTCP(o TCPObservation, now time.Time, maxAge time.Duration, currentEnvironmentID string) TCPAssessment {
	unknown:=TCPAssessment{Status:TCPUnknown}
	if !knownInterface(o.Interface)||!publicTarget(o.Target.Addr())||o.Target.Port()!=443||
		o.EnvironmentID==""||o.EnvironmentID!=currentEnvironmentID||
		o.ObservedAt.IsZero()||now.IsZero()||maxAge<=0||o.ObservedAt.After(now)||now.Sub(o.ObservedAt)>maxAge {
		return unknown
	}
	mark:=uint32(0x40000000)
	if o.Interface=="ppp0"{mark=0}
	if o.Mark!=mark||o.Table.Status!=TableCandidate||!o.Table.Prefix.IsValid()||
		!o.Table.Prefix.Contains(o.Target.Addr())||!o.RouteVerified||!o.SocketVerified||
		!o.PreflightPassed||!o.PostflightPassed||!o.BaselineRestored||!o.DialInvoked||
		!o.ElapsedKnown||o.ConnectElapsed<0{
		return unknown
	}
	switch o.Status {
	case TCPConnected:
		d:=o.ConnectElapsed
		return TCPAssessment{Status:TCPConnected,ConnectedElapsed:&d}
	case TCPRefused,TCPTimeout:
		return TCPAssessment{Status:o.Status}
	default:
		return unknown
	}
}
