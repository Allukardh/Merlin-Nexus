package measureproof

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestPilotGuardBaselinePairMatchesExistingDomains(t *testing.T) {
	ctx := context.Background()
	at := time.Unix(1000,0)
	for _, security := range []bool{false,true} {
		fixture := func() *envReader {
			r := pilotInvariantFixture(pilotBaseline,false)
			if !security {
				r.reads["cat /proc/net/ip6_tables_names"] = "nat\nraw\nmangle\nfilter\n"
				delete(r.reads,"ip6tables -t security -S")
			}
			return r
		}
		r := fixture()
		got,e := observePilotGuardBaselinePair(ctx,r,nativeClock(at))
		if e != nil || got.audit.digest == ([32]byte{}) || got.invariant.baseline == ([32]byte{}) ||
			got.audit.at.IsZero() || !got.audit.at.Equal(got.invariant.at) { t.Fatal(e) }
		old,e := auditPilot(ctx,fixture(),nativeClock(at))
		if e != nil || old.digest != got.audit.digest { t.Fatal("historical digest changed",e) }
		invariant,e := observePilotGuardInvariant(ctx,fixture(),nativeClock(at))
		if e != nil || invariant.baseline != got.invariant.baseline || invariant.current != got.invariant.current { t.Fatal("invariant digest changed",e) }
		for _, key := range []string{"wg show wgc1 endpoints","ip6tables -t nat -S","ip -6 route get 2606:4700:4700::1111 mark 0x40000001"} {
			n:=0
			for _,call:=range r.calls{if call==key{n++}}
			if n!=2{t.Fatal("duplicate or missing shared capture",key,n)}
		}
		for _,call:=range r.calls {
			if !security && call=="ip6tables -t security -S"{t.Fatal("unloaded security queried")}
		}
	}
}

func TestPilotGuardBaselinePairHistoricalRoutesSeparate(t *testing.T) {
	ctx:=context.Background()
	at:=time.Unix(1000,0)
	base,e:=observePilotGuardBaselinePair(ctx,pilotInvariantFixture(pilotBaseline,false),nativeClock(at))
	if e!=nil{t.Fatal(e)}
	r:=pilotInvariantFixture(pilotBaseline,false)
	for _,mark:=range []string{"0","0x40000000","0x40000001"}{
		key:="ip -6 route get 2606:4700:4700::1111 mark "+mark
		r.reads[key]=strings.Replace(r.reads[key],"2001:db8::1","2001:db8::9",1)
	}
	got,e:=observePilotGuardBaselinePair(ctx,r,nativeClock(at))
	if e!=nil||got.audit.digest==base.audit.digest||got.invariant.baseline!=base.invariant.baseline{t.Fatal("route outcomes not independent",e)}
	r=pilotInvariantFixture(pilotBaseline,false)
	key:="ip -6 route get 2606:4700:4700::1111 mark 0x40000000"
	r.reads[key]=strings.Replace(r.reads[key],"2001:db8::1","2001:db8::9",1)
	if v,e:=observePilotGuardBaselinePair(ctx,r,nativeClock(at));e==nil||v!=(pilotGuardBaselinePair{}){t.Fatal("inconsistent WAN source")}
}

func TestPilotGuardBaselinePairRefusesOverlayAndDrift(t *testing.T) {
	ctx:=context.Background()
	at:=time.Unix(1000,0)
	for _,shape:=range []pilotShape{pilotBaseOnly,pilotGuardPair,pilotActive}{
		for _,guard:=range []bool{false,true}{
			r:=pilotInvariantFixture(shape,guard)
			if v,e:=observePilotGuardBaselinePair(ctx,r,nativeClock(at));e==nil||v!=(pilotGuardBaselinePair{}){t.Fatal("overlay admitted",shape,guard)}
			for _,call:=range r.calls{if strings.Contains(call," route get "){t.Fatal("queried historical route after overlay rejection")}}
		}
	}
	for _,key:=range []string{"wg show wgc1 endpoints","ip6tables -t nat -S","ip -6 route get 2606:4700:4700::1111 mark 0","cat /proc/net/ip_tables_names"}{
		r:=&changingPilotReader{envReader:pilotInvariantFixture(pilotBaseline,false),key:key}
		if v,e:=observePilotGuardBaselinePair(ctx,r,nativeClock(at));e==nil||v!=(pilotGuardBaselinePair{}){t.Fatal("drift admitted",key,e)}
	}
	r:=pilotInvariantFixture(pilotBaseline,false)
	r.reads["ip6tables -t filter -S"]=pilotGuardChainFixture(fixturePilotGuardChain,"","","","")
	if v,e:=observePilotGuardBaselinePair(ctx,r,nativeClock(at));e==nil||v!=(pilotGuardBaselinePair{}){t.Fatal("partial admitted")}
	r=pilotInvariantFixture(pilotBaseline,false)
	c,cancel:=context.WithCancel(ctx);cancel()
	if v,e:=observePilotGuardBaselinePair(c,r,nativeClock(at));e==nil||v!=(pilotGuardBaselinePair{})||len(r.calls)!=0{t.Fatal("canceled capture")}
}
