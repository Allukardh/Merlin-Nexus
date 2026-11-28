package probe

import (
    "context"
    "errors"
    "fmt"
    "slices"
    "strings"
    "time"

    "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

const r2Target = "2606:4700:4700::1111"
const r2Interface = "wgc1"
const r2Mark = 0x40000000

// R2Report is diagnostic evidence only. It cannot be consumed as health,
// eligibility, or actual forwarded-client proof.
type R2Report struct {
    Interface string `json:"interface"`
    Target string `json:"target"`
    Mark string `json:"mark"`
    PreflightPassed bool `json:"preflight_passed"`
    DialInvoked bool `json:"dial_invoked"`
    SocketOptionsVerified bool `json:"socket_options_verified"`
    Status string `json:"status"`
    PostflightPassed bool `json:"postflight_passed"`
    ElapsedUS int64 `json:"elapsed_us"`
    ApplyEnabled bool `json:"apply_enabled"`
    ForwardedClientVerified bool `json:"forwarded_client_verified"`
}

type r2Dial func(context.Context) (bool, string)

func normalizedRows(raw string) []string {
    var rows []string
    for _, row := range strings.Split(raw, "\n") {
        if fields := strings.Fields(row); len(fields) > 0 {
            rows = append(rows, strings.Join(fields, " "))
        }
    }
    return rows
}

func r2PolicyOK(raw string) bool {
    return slices.Equal(normalizedRows(raw), []string{
        "0: from all lookup local",
        "10000: from all to "+r2Target+" fwmark 0x40000000 iif lo lookup wgc1",
        "10001: from all to "+r2Target+" fwmark 0x40000000 iif lo prohibit",
        "32766: from all lookup main",
    })
}

// Exact observed native mangle shape; no arbitrary chain, jump, OUTPUT
// transformation, or extra mark match is accepted. The native postrouting
// low-bit mark is intentionally recognized, not treated as socket readback.
func r2MangleOK(raw string) bool {
    expected := map[string]bool{}
    for _, chain := range []string{"PREROUTING","INPUT","FORWARD","OUTPUT","POSTROUTING"} {
        expected["-P "+chain+" ACCEPT"] = true
    }
    for i:=1; i<=5; i++ {
        expected[fmt.Sprintf("-A PREROUTING -i wgc%d -j MARK --set-xmark 0x1/0x1",i)] = true
        expected[fmt.Sprintf("-A POSTROUTING -o wgc%d -j MARK --set-xmark 0x1/0x1",i)] = true
    }
    for _, row := range normalizedRows(raw) {
        if !expected[row] { return false }
        delete(expected,row)
    }
    return len(expected)==0
}
func r2FWMarksOK(raw string) bool {
    expected:=map[string]bool{}
    for i:=1;i<=5;i++ {expected[fmt.Sprintf("wgc%d off",i)]=true}
    for _,row:=range normalizedRows(raw) {
        if !expected[row] {return false}
        delete(expected,row)
    }
    return len(expected)==0
}
func r2RouteOK(raw, iface string) bool {
    rows:=normalizedRows(raw)
    if len(rows)==0 {return false}
    fields:=strings.Fields(rows[0])
    if len(fields)<3 || fields[0]!=r2Target {return false}
    count:=0
    for _, row:=range rows {
        f:=strings.Fields(row)
        for i,v:=range f {
            switch v {
            case "unreachable","blackhole","prohibit","throw","local","multicast","anycast","nexthop":
                return false
            case "dev":
                if i+1>=len(f)||f[i+1]!=iface {return false}
                count++
            }
        }
    }
    return count==1
}
func r2Preflight(ctx context.Context,r systemio.Runner) bool {
    raw,e:=r.Run(ctx,"ip","-6","rule","show")
    if e!=nil||!r2PolicyOK(raw){return false}
    raw,e=r.Run(ctx,"ip6tables","-t","mangle","-S")
    if e!=nil||!r2MangleOK(raw){return false}
    raw,e=r.Run(ctx,"wg","show","all","fwmark")
    if e!=nil||!r2FWMarksOK(raw){return false}
    for _,q:=range []struct{iface string; args []string}{
        {"ppp0",[]string{"mark","0"}},
        {"wgc1",[]string{"mark","0x40000000"}},
        {"wgc1",[]string{"mark","0x40000000","oif","wgc1"}},
    } {
        args:=append([]string{"-6","route","get",r2Target},q.args...)
        raw,e=r.Run(ctx,"ip",args...)
        if e!=nil||!r2RouteOK(raw,q.iface){return false}
    }
    raw,e=r.Run(ctx,"ip","-6","rule","show")
    return e==nil&&r2PolicyOK(raw)&&ctx.Err()==nil
}

// RunR2 performs one fixed endpoint dial only while the externally managed
// experiment rules are present. This function never adds or deletes rules.
func RunR2(ctx context.Context)(R2Report,error){
    return runR2(ctx,systemio.R2Runner{},dialR2)
}
func runR2(ctx context.Context,r systemio.Runner,dial r2Dial)(out R2Report,err error){
    start:=time.Now()
    defer func(){out.ElapsedUS=time.Since(start).Microseconds()}()
    out=R2Report{Interface:r2Interface,Target:"["+r2Target+"]:443",Mark:"0x40000000",Status:"preflight_blocked"}
    if ctx.Err()!=nil||r==nil||dial==nil||!r2Preflight(ctx,r){return out,errors.New("R2 preflight blocked; no dial")}
    out.PreflightPassed=true
    out.DialInvoked=true
    out.SocketOptionsVerified,out.Status=dial(ctx)
    out.PostflightPassed=r2Preflight(ctx,r)
    if !out.PostflightPassed{return out,errors.New("R2 postflight incomplete; do not use observation")}
    if !out.SocketOptionsVerified{return out,errors.New("R2 socket options not verified")}
    return out,nil
}
