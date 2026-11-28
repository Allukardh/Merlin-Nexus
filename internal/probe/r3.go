package probe

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type r3Cell struct {
	iface, target, mark string
	markValue int
}

func r3CellFor(iface, endpoint string) (r3Cell, bool) {
	c := r3Cell{iface: iface, mark: "0x40000000", markValue: r2Mark}
	switch iface {
	case "ppp0":
		c.mark, c.markValue = "0", 0
	case "wgc1", "wgc2", "wgc3", "wgc4", "wgc5":
	default:
		return r3Cell{}, false
	}
	switch endpoint {
	case "cloudflare":
		c.target = r2Target
	case "google":
		c.target = "2001:4860:4860::8888"
	default:
		return r3Cell{}, false
	}
	return c, true
}

func (c r3Cell) valid() bool {
	for _, endpoint := range []string{"cloudflare","google"} {
		if expected, ok := r3CellFor(c.iface,endpoint); ok && expected==c {return true}
	}
	return false
}

func (c r3Cell) address() string {return "["+c.target+"]:443"}

// R3Report is comparative diagnostic evidence, not a health/rank input.
type R3Report struct {
	Interface string `json:"interface"`
	Target string `json:"target"`
	Mark string `json:"mark"`
	PreflightPassed bool `json:"preflight_passed"`
	DialInvoked bool `json:"dial_invoked"`
	SocketOptionsVerified bool `json:"socket_options_verified"`
	Status string `json:"status"`
	ConnectElapsedUS *int64 `json:"connect_elapsed_us,omitempty"`
	PostflightPassed bool `json:"postflight_passed"`
	ElapsedUS int64 `json:"elapsed_us"`
	ApplyEnabled bool `json:"apply_enabled"`
	ForwardedClientVerified bool `json:"forwarded_client_verified"`
}

type r3DialResult struct {
	verified bool
	status string
	connectUS *int64
}
type r3Dial func(context.Context,r3Cell) r3DialResult

func r3PolicyOK(raw string,c r3Cell) bool {
	if !c.valid(){return false}
	expected:=[]string{"0: from all lookup local"}
	if c.markValue!=0 {
		prefix:="from all to "+c.target+" fwmark "+c.mark+" iif lo "
		expected=append(expected,"10000: "+prefix+"lookup "+c.iface,"10001: "+prefix+"prohibit")
	}
	return slices.Equal(normalizedRows(raw),append(expected,"32766: from all lookup main"))
}

func r3RouteOK(raw,target,iface string) bool {
	rows:=normalizedRows(raw)
	if len(rows)==0 || len(rows)>2 {return false}
	fields:=strings.Fields(rows[0])
	if len(fields)<3 || fields[0]!=target {return false}
	if len(rows)==2 && strings.Fields(rows[1])[0]!="cache" {return false}
	count:=0
	for _, row:=range rows {
		f:=strings.Fields(row)
		for i,v:=range f {
			switch v {
			case "unreachable","blackhole","prohibit","throw","local","multicast","anycast","nexthop":
				return false
			case "dev":
				if i+1>=len(f)||f[i+1]!=iface||row!=rows[0] {return false}
				count++
			}
		}
	}
	return count==1
}

func r3Preflight(ctx context.Context,r systemio.Runner,c r3Cell) bool {
	if !c.valid() || ctx.Err()!=nil {return false}
	raw,e:=r.Run(ctx,"ip","-6","rule","show")
	if e!=nil||!r3PolicyOK(raw,c){return false}
	raw,e=r.Run(ctx,"ip6tables","-t","mangle","-S")
	if e!=nil||!r2MangleOK(raw){return false}
	raw,e=r.Run(ctx,"wg","show","all","fwmark")
	if e!=nil||!r2FWMarksOK(raw){return false}
	queries:=[]struct{iface string;args []string}{
		{"ppp0",[]string{"mark","0"}},
	}
	if c.markValue!=0 {
		queries=append(queries,struct{iface string;args []string}{c.iface,[]string{"mark",c.mark}})
	}
	queries=append(queries,struct{iface string;args []string}{c.iface,[]string{"mark",c.mark,"oif",c.iface}})
	for _,q:=range queries {
		args:=append([]string{"-6","route","get",c.target},q.args...)
		raw,e=r.Run(ctx,"ip",args...)
		if e!=nil||!r3RouteOK(raw,c.target,q.iface){return false}
	}
	raw,e=r.Run(ctx,"ip","-6","rule","show")
	return e==nil&&r3PolicyOK(raw,c)&&ctx.Err()==nil
}

// RunR3Cell opens at most one socket for a closed interface/endpoint pair.
// The operator's external wrapper owns the temporary rules and sequencing.
func RunR3Cell(ctx context.Context,iface,endpoint string)(R3Report,error){
	return runR3Cell(ctx,systemio.R3Runner{},dialR3,iface,endpoint)
}

func runR3Cell(ctx context.Context,r systemio.Runner,dial r3Dial,iface,endpoint string)(out R3Report,err error){
	start:=time.Now()
	defer func(){out.ElapsedUS=time.Since(start).Microseconds()}()
	c,ok:=r3CellFor(iface,endpoint)
	if !ok {
		out.Status="invalid_cell"
		return out,errors.New("R3 invalid interface or endpoint")
	}
	out=R3Report{Interface:c.iface,Target:c.address(),Mark:c.mark,Status:"preflight_blocked"}
	if ctx.Err()!=nil||r==nil||dial==nil||!r3Preflight(ctx,r,c){return out,errors.New("R3 preflight blocked; no dial")}
	out.PreflightPassed=true
	out.DialInvoked=true
	result:=dial(ctx,c)
	out.SocketOptionsVerified,out.Status,out.ConnectElapsedUS=result.verified,result.status,result.connectUS
	out.PostflightPassed=r3Preflight(ctx,r,c)
	if !out.PostflightPassed{return out,errors.New("R3 postflight incomplete; do not use observation")}
	if !result.verified||result.connectUS==nil||*result.connectUS<0{return out,errors.New("R3 socket proof incomplete")}
	switch result.status {
	case "connected","refused","timeout":
		return out,nil
	default:
		return out,errors.New("R3 connection or local setup inconclusive; stop batch")
	}
}
