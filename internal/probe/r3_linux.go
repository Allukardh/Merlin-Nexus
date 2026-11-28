//go:build linux && (amd64 || arm64)

package probe

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

func dialR3(ctx context.Context,c r3Cell) r3DialResult {
	if !c.valid()||ctx.Err()!=nil{return r3DialResult{status:"socket_setup_failed"}}
	var called atomic.Bool
	var verified atomic.Bool
	var started time.Time
	d:=net.Dialer{Timeout:3*time.Second,Control:func(network,address string,raw syscall.RawConn)error{
		if !called.CompareAndSwap(false,true)||network!="tcp6"||address!=c.address()||ctx.Err()!=nil{
			return errors.New("R3 socket scope mismatch")
		}
		var setup error
		if err:=raw.Control(func(fd uintptr){
			f:=int(fd)
			if setup=syscall.SetsockoptString(f,syscall.SOL_SOCKET,syscall.SO_BINDTODEVICE,c.iface);setup!=nil{return}
			if setup=syscall.SetsockoptInt(f,syscall.SOL_SOCKET,syscall.SO_MARK,c.markValue);setup!=nil{return}
			var mark int
			mark,setup=syscall.GetsockoptInt(f,syscall.SOL_SOCKET,syscall.SO_MARK)
			if setup!=nil{return}
			var dev string
			dev,setup=r2BoundDevice(f)
			if setup!=nil{return}
			if mark!=c.markValue||dev!=c.iface{setup=errors.New("R3 socket readback mismatch");return}
			if ctx.Err()!=nil{setup=ctx.Err();return}
			started=time.Now()
			verified.Store(true)
		});err!=nil{return err}
		return setup
	}}
	conn,err:=d.DialContext(ctx,"tcp6",c.address())
	end:=time.Now()
	var closeErr error
	if conn!=nil{closeErr=conn.Close()}
	if !verified.Load(){return r3DialResult{status:"socket_setup_failed"}}
	us:=end.Sub(started).Microseconds()
	out:=r3DialResult{verified:true,connectUS:&us,status:"connect_error"}
	switch {
	case closeErr!=nil: out.status="close_failed"
	case ctx.Err()!=nil: out.status="cancelled"
	case err==nil&&conn!=nil: out.status="connected"
	case errors.Is(err,syscall.ECONNREFUSED): out.status="refused"
	default:
		var ne net.Error
		if errors.As(err,&ne)&&ne.Timeout(){out.status="timeout"}
	}
	return out
}
