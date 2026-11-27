package probe

import (
 "context"
 "net/netip"
 "regexp"
 "time"
)
type TCPStatus string
const(
 TCPConnected TCPStatus="connected"
 TCPTimeout TCPStatus="timeout"
 TCPUnknown TCPStatus="unknown"
)
type TCPDialer interface{
 Connect(context.Context,string,netip.AddrPort,time.Duration)TCPStatus
}
// BoundTCP uses a native Linux socket binding, never an unbound fallback.
type BoundTCP struct{}
var tcpInterface=regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
func(BoundTCP)Connect(ctx context.Context,iface string,target netip.AddrPort,timeout time.Duration)TCPStatus{
 ip:=target.Addr()
 if ctx.Err()!=nil||!tcpInterface.MatchString(iface)||!ip.IsGlobalUnicast()||ip.IsPrivate()||ip.Is4In6()||ip.Zone()!=""||target.Port()!=443||timeout<=0||timeout>3*time.Second{return TCPUnknown}
 return connectBound(ctx,iface,target,timeout)
}
