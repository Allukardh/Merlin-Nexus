//go:build !linux

package probe
import("context";"net/netip";"time")
func connectBound(context.Context,string,netip.AddrPort,time.Duration)TCPStatus{return TCPUnknown}
