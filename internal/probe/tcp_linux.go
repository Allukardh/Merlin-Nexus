//go:build linux

package probe
import (
 "context"
 "net"
 "net/netip"
 "sync/atomic"
 "syscall"
 "time"
)
func connectBound(ctx context.Context,iface string,target netip.AddrPort,timeout time.Duration)TCPStatus{
 var bound atomic.Bool
 d:=net.Dialer{Timeout:timeout,Control:func(_, _ string,raw syscall.RawConn)error{
  var setErr error
  if e:=raw.Control(func(fd uintptr){setErr=syscall.SetsockoptString(int(fd),syscall.SOL_SOCKET,syscall.SO_BINDTODEVICE,iface)});e!=nil{return e}
  if setErr==nil{bound.Store(true)}
  return setErr
 }}
 network:="tcp6";if target.Addr().Is4(){network="tcp4"}
 conn,e:=d.DialContext(ctx,network,target.String())
 if conn!=nil{_ = conn.Close()}
 if ctx.Err()!=nil||!bound.Load(){return TCPUnknown}
 if e==nil{return TCPConnected}
 // Only a timeout after successful interface binding is negative path
 // evidence. Permission, refusal, local routing and cancellation errors
 // are not treated as confirmed blackholes.
 if n,ok:=e.(net.Error);ok&&n.Timeout(){return TCPTimeout}
 return TCPUnknown
}
