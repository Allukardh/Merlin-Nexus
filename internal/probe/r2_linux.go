//go:build linux && (amd64 || arm64)

package probe

import (
    "context"
    "errors"
    "net"
    "strings"
    "syscall"
    "time"
    "unsafe"
)

// Read back SO_BINDTODEVICE with the native getsockopt ABI, including the
// returned byte count. No third-party runtime dependencies.
func r2BoundDevice(fd int)(string,error){
    var buf [16]byte
    n:=uint32(len(buf))
    _,_,errno:=syscall.Syscall6(syscall.SYS_GETSOCKOPT,uintptr(fd),syscall.SOL_SOCKET,syscall.SO_BINDTODEVICE,uintptr(unsafe.Pointer(&buf[0])),uintptr(unsafe.Pointer(&n)),0)
    if errno!=0{return "",errno}
    if n==0||n>uint32(len(buf)){return "",errors.New("invalid device readback")}
    return strings.TrimRight(string(buf[:n]),"\x00"),nil
}

func dialR2(ctx context.Context)(bool,string){
    verified:=false
    d:=net.Dialer{Timeout:3*time.Second,Control:func(network,address string,raw syscall.RawConn)error{
        if network!="tcp6"||address!="["+r2Target+"]:443"||ctx.Err()!=nil{
            return errors.New("R2 socket scope mismatch")
        }
        var setup error
        if err:=raw.Control(func(fd uintptr){
            f:=int(fd)
            if setup=syscall.SetsockoptString(f,syscall.SOL_SOCKET,syscall.SO_BINDTODEVICE,r2Interface);setup!=nil{return}
            if setup=syscall.SetsockoptInt(f,syscall.SOL_SOCKET,syscall.SO_MARK,r2Mark);setup!=nil{return}
            var mark int
            mark,setup=syscall.GetsockoptInt(f,syscall.SOL_SOCKET,syscall.SO_MARK)
            if setup!=nil{return}
            var dev string
            dev,setup=r2BoundDevice(f)
            if setup!=nil{return}
            if mark!=r2Mark||dev!=r2Interface{setup=errors.New("R2 socket readback mismatch");return}
            verified=true
        });err!=nil{return err}
        return setup
    }}
    conn,err:=d.DialContext(ctx,"tcp6","["+r2Target+"]:443")
    if conn!=nil{_ = conn.Close()}
    if !verified{return false,"socket_setup_failed"}
    if ctx.Err()!=nil{return true,"cancelled"}
    if err==nil{return true,"connected"}
    if errors.Is(err,syscall.ECONNREFUSED){return true,"refused"}
    var ne net.Error
    if errors.As(err,&ne)&&ne.Timeout(){return true,"timeout"}
    return true,"connect_error"
}
