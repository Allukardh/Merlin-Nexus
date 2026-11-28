package probe

import (
    "context"
    "fmt"
    "strings"
    "testing"
)

type r2Fake struct{ replies map[string]string; calls int; mutate bool }
func(f *r2Fake)Run(_ context.Context,n string,a ...string)(string,error){
    f.calls++
    if f.mutate&&f.calls>7{return "",fmt.Errorf("changed")}
    v,ok:=f.replies[n+" "+strings.Join(a," ")]
    if !ok{return "",fmt.Errorf("unexpected command")}
    return v,nil
}
func r2Fixture()*r2Fake{
    m:="-P PREROUTING ACCEPT\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-P POSTROUTING ACCEPT\n"
    w:=""
    for i:=1;i<=5;i++{
        m+=fmt.Sprintf("-A PREROUTING -i wgc%d -j MARK --set-xmark 0x1/0x1\n-A POSTROUTING -o wgc%d -j MARK --set-xmark 0x1/0x1\n",i,i)
        w+=fmt.Sprintf("wgc%d off\n",i)
    }
    return &r2Fake{replies:map[string]string{
        "ip -6 rule show":"0: from all lookup local\n10000: from all to "+r2Target+" fwmark 0x40000000 iif lo lookup wgc1\n10001: from all to "+r2Target+" fwmark 0x40000000 iif lo prohibit\n32766: from all lookup main\n",
        "ip6tables -t mangle -S":m,
        "wg show all fwmark":w,
        "ip -6 route get "+r2Target+" mark 0":r2Target+" dev ppp0 src 2001:db8::1",
        "ip -6 route get "+r2Target+" mark 0x40000000":r2Target+" dev wgc1 src 2001:db8::2",
        "ip -6 route get "+r2Target+" mark 0x40000000 oif wgc1":r2Target+" dev wgc1 src 2001:db8::2",
    }}
}
func TestR2OneDialAndNoApply(t *testing.T){
    f:=r2Fixture()
    calls:=0
    out,e:=runR2(context.Background(),f,func(context.Context)(bool,string){calls++;return true,"connected"})
    if e!=nil||calls!=1||!out.PreflightPassed||!out.PostflightPassed||!out.SocketOptionsVerified||out.ApplyEnabled||out.ForwardedClientVerified||out.Status!="connected"{t.Fatalf("%+v %v calls=%d",out,e,calls)}
}
func TestR2RejectsChangedPolicyBeforeDial(t *testing.T){
    for _,key:=range []string{"ip -6 rule show","ip6tables -t mangle -S","wg show all fwmark","ip -6 route get "+r2Target+" mark 0","ip -6 route get "+r2Target+" mark 0x40000000","ip -6 route get "+r2Target+" mark 0x40000000 oif wgc1"}{
        t.Run(key,func(t *testing.T){
            f:=r2Fixture();f.replies[key]+="\nunexpected dev wrong"
            out,e:=runR2(context.Background(),f,func(context.Context)(bool,string){t.Fatal("dial invoked");return false,""})
            if e==nil||out.DialInvoked||out.PreflightPassed{t.Fatalf("%+v %v",out,e)}
        })
    }
}
func TestR2PostflightAndSetupFailure(t *testing.T){
    f:=r2Fixture();f.mutate=true
    out,e:=runR2(context.Background(),f,func(context.Context)(bool,string){return true,"connected"})
    if e==nil||out.PostflightPassed||!out.DialInvoked{t.Fatalf("%+v %v",out,e)}
    out,e=runR2(context.Background(),r2Fixture(),func(context.Context)(bool,string){return false,"socket_setup_failed"})
    if e==nil||!out.PostflightPassed||out.SocketOptionsVerified{t.Fatalf("%+v %v",out,e)}
}
func TestR2TimeoutNotOutage(t *testing.T){
    out,e:=runR2(context.Background(),r2Fixture(),func(context.Context)(bool,string){return true,"timeout"})
    if e!=nil||out.Status!="timeout"||out.ApplyEnabled||out.ForwardedClientVerified{t.Fatalf("%+v %v",out,e)}
}
func TestR2CancelledNoDial(t *testing.T){
    ctx,cancel:=context.WithCancel(context.Background());cancel()
    out,e:=runR2(ctx,r2Fixture(),func(context.Context)(bool,string){t.Fatal("dial invoked");return false,""})
    if e==nil||out.DialInvoked{t.Fatalf("%+v %v",out,e)}
}
