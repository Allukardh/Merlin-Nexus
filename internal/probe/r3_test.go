package probe

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func r3Fixture(c r3Cell)*r2Fake {
	f:=r2Fixture()
	rows:=[]string{"0: from all lookup local"}
	if c.markValue!=0 {
		p:="from all to "+c.target+" fwmark "+c.mark+" iif lo "
		rows=append(rows,"10000: "+p+"lookup "+c.iface,"10001: "+p+"prohibit")
	}
	f.replies["ip -6 rule show"]=strings.Join(append(rows,"32766: from all lookup main"),"\n")
	base:="ip -6 route get "+c.target+" mark "
	f.replies[base+"0"]=c.target+" dev ppp0 src 2001:db8::1\n cache"
	f.replies[base+c.mark]=c.target+" dev "+c.iface+" src 2001:db8::2\n cache"
	f.replies[base+c.mark+" oif "+c.iface]=f.replies[base+c.mark]
	return f
}
func r3Result(status string)r3DialResult{n:=int64(1234);return r3DialResult{true,status,&n}}
func TestR3Matrix(t *testing.T){
	for _,iface:=range []string{"ppp0","wgc1","wgc2","wgc3","wgc4","wgc5"}{
		for _,endpoint:=range []string{"cloudflare","google"}{
			t.Run(iface+"/"+endpoint,func(t *testing.T){
				c,ok:=r3CellFor(iface,endpoint)
				if !ok{t.Fatal("invalid expected cell")}
				calls:=0
				out,e:=runR3Cell(context.Background(),r3Fixture(c),func(_ context.Context,got r3Cell)r3DialResult{
					calls++;if got!=c{t.Fatal(got)};return r3Result("connected")
				},iface,endpoint)
				if e!=nil||calls!=1||!out.PreflightPassed||!out.PostflightPassed||!out.SocketOptionsVerified||out.ConnectElapsedUS==nil||*out.ConnectElapsedUS!=1234||out.Status!="connected"||out.Mark!=c.mark||out.ApplyEnabled||out.ForwardedClientVerified{t.Fatalf("%+v %v calls=%d",out,e,calls)}
			})
		}
	}
}
func TestR3InvalidCell(t *testing.T){
	for _,v:=range [][2]string{{"wan","google"},{"wgc6","google"},{"wgc1","example.com"},{"wgc1","2606:4700:4700::1111"},{"ppp0","google:443"}}{
		f:=r2Fixture()
		out,e:=runR3Cell(context.Background(),f,func(context.Context,r3Cell)r3DialResult{t.Fatal("dial invoked");return r3DialResult{}},v[0],v[1])
		if e==nil||out.DialInvoked||f.calls!=0{t.Fatalf("%+v %v",out,e)}
	}
}
func TestR3PolicyAndRoutesFailClosed(t *testing.T){
	c,_:=r3CellFor("wgc4","google")
	base:="ip -6 route get "+c.target+" mark "
	for _,k:=range []string{"ip -6 rule show","ip6tables -t mangle -S","wg show all fwmark",base+"0",base+c.mark,base+c.mark+" oif "+c.iface}{
		t.Run(k,func(t *testing.T){
			f:=r3Fixture(c);f.replies[k]+="\nunexpected dev wrong"
			out,e:=runR3Cell(context.Background(),f,func(context.Context,r3Cell)r3DialResult{t.Fatal("dial invoked");return r3DialResult{}},c.iface,"google")
			if e==nil||out.DialInvoked{t.Fatalf("%+v %v",out,e)}
		})
	}
	f:=r3Fixture(c);f.replies["ip -6 rule show"]=strings.ReplaceAll(f.replies["ip -6 rule show"],"lookup wgc4","lookup wgc3")
	out,e:=runR3Cell(context.Background(),f,func(context.Context,r3Cell)r3DialResult{t.Fatal("dial invoked");return r3DialResult{}},c.iface,"google")
	if e==nil||out.DialInvoked{t.Fatalf("%+v %v",out,e)}
}
func TestR3WANRejectsExperimentRules(t *testing.T){
	c,_:=r3CellFor("ppp0","google")
	tunnel,_:=r3CellFor("wgc1","google")
	f:=r3Fixture(c);f.replies["ip -6 rule show"]=r3Fixture(tunnel).replies["ip -6 rule show"]
	out,e:=runR3Cell(context.Background(),f,func(context.Context,r3Cell)r3DialResult{t.Fatal("dial invoked");return r3DialResult{}},c.iface,"google")
	if e==nil||out.DialInvoked{t.Fatalf("%+v %v",out,e)}
}
func TestR3Statuses(t *testing.T){
	c,_:=r3CellFor("wgc2","cloudflare")
	for _,status:=range []string{"connected","timeout","refused","connect_error","cancelled","close_failed","socket_setup_failed"}{
		t.Run(status,func(t *testing.T){
			result:=r3Result(status);if status=="socket_setup_failed"{result=r3DialResult{status:status}}
			out,e:=runR3Cell(context.Background(),r3Fixture(c),func(context.Context,r3Cell)r3DialResult{return result},c.iface,"cloudflare")
			wantOK:=status=="connected"||status=="timeout"||status=="refused"
			if (e==nil)!=wantOK||out.Status!=status||out.ApplyEnabled{t.Fatalf("%+v %v",out,e)}
		})
	}
}
func TestR3PostflightDrift(t *testing.T){
	c,_:=r3CellFor("wgc1","cloudflare");f:=r3Fixture(c)
	out,e:=runR3Cell(context.Background(),f,func(context.Context,r3Cell)r3DialResult{
		f.replies["ip -6 rule show"]="0: from all lookup local\n32766: from all lookup main"
		return r3Result("connected")
	},c.iface,"cloudflare")
	if e==nil||out.PostflightPassed||!out.DialInvoked{t.Fatalf("%+v %v",out,e)}
}
func TestR3Cancelled(t *testing.T){
	ctx,cancel:=context.WithCancel(context.Background());cancel()
	c,_:=r3CellFor("ppp0","google")
	out,e:=runR3Cell(ctx,r3Fixture(c),func(context.Context,r3Cell)r3DialResult{t.Fatal("dial invoked");return r3DialResult{}},c.iface,"google")
	if e==nil||out.DialInvoked{t.Fatalf("%+v %v",out,e)}
}
func TestR3RouteParser(t *testing.T){
	c,_:=r3CellFor("wgc1","google")
	good:=fmt.Sprintf("%s dev %s src 2001:db8::1\n cache",c.target,c.iface)
	if !r3RouteOK(good,c.target,c.iface){t.Fatal("expected valid route")}
	for _,raw:=range []string{good+"\nextra",good+" nexthop",good+" dev wgc1","unreachable "+good,"::1 dev wgc1",c.target+" dev wgc2",c.target+"\n cache dev wgc1"}{
		if r3RouteOK(raw,c.target,c.iface){t.Fatalf("accepted %q",raw)}
	}
}
