// Package kernelrules implements exact policy-rule ownership. It is not
// exposed by the preview CLI. Callers must hold the control lock and guard
// affected traffic before applying changes to the kernel.
package kernelrules

import (
	"context"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type Family string

const (
	V4 Family = "-4"
	V6 Family = "-6"
	First4 = 9000
	Last4 = 9999
	First6 = 12101
	Last6 = 12106
	Mask6 = 0xf0000
)

type Rule struct {
	Family Family `json:"family"`
	Priority int `json:"priority"`
	Source string `json:"source"`
	Mark int `json:"mark,omitempty"`
	Table string `json:"table"`
}

type Ledger struct {
	IPv4 []Rule `json:"ipv4"`
	IPv6 []Rule `json:"ipv6"`
}

func validTable(table string) bool {
	return table=="main" || (len(table)==4 && strings.HasPrefix(table,"wgc") && table[3]>='1' && table[3]<='5')
}

func reserved(f Family,n int) bool {
	return (f==V4 && n>=First4 && n<=Last4) || (f==V6 && n>=First6 && n<=Last6)
}

func (r Rule) Validate() error {
	if !reserved(r.Family,r.Priority) || !validTable(r.Table) { return fmt.Errorf("invalid rule %+v",r) }
	if r.Family==V4 {
		ip,err:=netip.ParseAddr(r.Source)
		if err!=nil || !ip.Is4() || ip.String()!=r.Source || r.Mark!=0 { return fmt.Errorf("invalid IPv4 rule %+v",r) }
	} else {
		n:=r.Priority-12100
		table:=fmt.Sprintf("wgc%d",n)
		if n==6 { table="main" }
		if r.Source!="all" || r.Mark!=n*0x10000 || r.Table!=table { return fmt.Errorf("invalid IPv6 rule %+v",r) }
	}
	return nil
}

func sorted(in []Rule) []Rule {
	out:=append([]Rule(nil),in...)
	sort.Slice(out,func(i,j int)bool{return out[i].Priority<out[j].Priority})
	return out
}

func index(f Family, rules []Rule) (map[int]Rule,error) {
	out:=map[int]Rule{}
	sources:=map[string]bool{}
	for _,r:=range rules {
		if err:=r.Validate();err!=nil { return nil,err }
		if r.Family!=f {return nil,fmt.Errorf("wrong family in ledger")}
		if _,ok:=out[r.Priority];ok {return nil,fmt.Errorf("duplicate priority %d",r.Priority)}
		if f==V4 && sources[r.Source] {return nil,fmt.Errorf("duplicate source %s",r.Source)}
		out[r.Priority],sources[r.Source]=r,true
	}
	return out,nil
}

// ParseReserved refuses any selector not included in the ownership contract,
// even if the rule otherwise has the expected source, mark or lookup table.
// Rules outside the reserved ranges are not claimed or altered.
func ParseReserved(f Family,raw string)([]Rule,error){
	if f!=V4 && f!=V6 {return nil,fmt.Errorf("invalid family")}
	if strings.TrimSpace(raw)=="" {return nil,fmt.Errorf("empty kernel rule observation")}
	var out []Rule
	for _,line:=range strings.Split(raw,"\n"){
		fields:=strings.Fields(line)
		if len(fields)==0 {continue}
		n,err:=strconv.Atoi(strings.TrimSuffix(fields[0],":"))
		if err!=nil || n<0 || !strings.HasSuffix(fields[0],":"){return nil,fmt.Errorf("malformed policy rule %q",line)}
		if !reserved(f,n){continue}
		r:=Rule{Family:f,Priority:n}
		if f==V4 && len(fields)==5 && fields[1]=="from" && fields[3]=="lookup" {
			r.Source=strings.TrimSuffix(fields[2],"/32")
			r.Table=fields[4]
		} else if f==V6 && len(fields)==7 && fields[1]=="from" && fields[2]=="all" && fields[3]=="fwmark" && fields[5]=="lookup" {
			r.Source,r.Table="all",fields[6]
			mark:=strings.Split(fields[4],"/")
			if len(mark)!=2 {return nil,fmt.Errorf("unexpected mark %q",fields[4])}
			a,e1:=strconv.ParseUint(mark[0],0,32)
			b,e2:=strconv.ParseUint(mark[1],0,32)
			if e1!=nil || e2!=nil || b!=Mask6 {return nil,fmt.Errorf("unexpected mark mask %q",fields[4])}
			r.Mark=int(a)
		} else {return nil,fmt.Errorf("foreign selector at %s priority %d: %s",f,n,line)}
		if err:=r.Validate();err!=nil{return nil,err}
		out=append(out,r)
	}
	if _,err:=index(f,out);err!=nil{return nil,err}
	return sorted(out),nil
}

func exact(f Family,got,want []Rule)error{
	a,err:=index(f,got);if err!=nil{return err}
	b,err:=index(f,want);if err!=nil{return err}
	if len(a)!=len(b){return fmt.Errorf("%s ownership count mismatch: observed %d expected %d",f,len(a),len(b))}
	for n,r:=range b{if a[n]!=r{return fmt.Errorf("%s ownership mismatch at %d",f,n)}}
	return nil
}

func (l Ledger) Validate()error{
	if _,err:=index(V4,l.IPv4);err!=nil{return err}
	_,err:=index(V6,l.IPv6);return err
}

func (l Ledger) Verify(raw4,raw6 string)error{
	for _,row:=range []struct{f Family;raw string;want []Rule}{{V4,raw4,l.IPv4},{V6,raw6,l.IPv6}}{
		got,err:=ParseReserved(row.f,row.raw);if err!=nil{return err}
		if err=exact(row.f,got,row.want);err!=nil{return err}
	}
	return nil
}

// Build derives both ledgers from one verified projection. Preserve an
// existing priority for the same source; reserve all prior priorities during
// allocation so a different source cannot reuse one mid-transaction.
func Build(p routing.KernelProjection,prior Ledger)(Ledger,error){
	return buildLedger(p.IPv4Overrides,p.IPv6Targets,prior)
}

func buildLedger(overrides map[string]string, targets []ipv6.Target, prior Ledger)(Ledger,error){
	var out Ledger
	if err:=prior.Validate();err!=nil{return out,err}
	bySource:=map[string]Rule{}
	used:=map[int]bool{}
	for _,r:=range prior.IPv4{bySource[r.Source]=r;used[r.Priority]=true}
	ips:=make([]string,0,len(overrides))
	for ip:=range overrides{ips=append(ips,ip)}
	sort.Strings(ips)
	for _,ip:=range ips{
		r,ok:=bySource[ip]
		if !ok{
			h:=fnv.New32a();_,_=h.Write([]byte(ip))
			n:=First4+int(h.Sum32()%uint32(Last4-First4+1))
			for steps:=0;used[n];steps++{
				if steps>=Last4-First4{return out,fmt.Errorf("IPv4 priority range exhausted")}
				n++;if n>Last4{n=First4}
			}
			r=Rule{Family:V4,Priority:n,Source:ip}
			used[n]=true
		}
		r.Table=overrides[ip]
		if err:=r.Validate();err!=nil{return out,err}
		out.IPv4=append(out.IPv4,r)
	}
	seen:=map[int]Rule{}
	for _,t:=range targets{
		table:=t.Destination;if table=="wan"{table="main"}
		r:=Rule{Family:V6,Priority:t.Priority,Source:"all",Mark:t.Mark,Table:table}
		if err:=r.Validate();err!=nil{return out,err}
		if old,ok:=seen[r.Priority];ok && old!=r{return out,fmt.Errorf("inconsistent IPv6 target")}
		seen[r.Priority]=r
	}
	for _,r:=range seen{out.IPv6=append(out.IPv6,r)}
	out.IPv4,out.IPv6=sorted(out.IPv4),sorted(out.IPv6)
	return out,out.Validate()
}

func read(ctx context.Context,runner systemio.Runner,f Family)([]Rule,error){
	raw,err:=runner.Run(ctx,"ip",string(f),"rule","show")
	if err!=nil{return nil,err}
	return ParseReserved(f,raw)
}

func command(r Rule,op string)[]string{
	args:=[]string{string(r.Family),"rule",op,"pref",strconv.Itoa(r.Priority),"from",r.Source}
	if r.Family==V6{args=append(args,"fwmark",fmt.Sprintf("0x%x/0x%x",r.Mark,Mask6))}
	return append(args,"lookup",r.Table)
}

// Reconcile changes only exact known rules; before every write the entire
// reserved family is checked against the last observed state. On failure
// return without speculative deletion; Recover can converge from a known
// subset of the old/new ledger. Kernel changes are NOT globally atomic.
func Reconcile(ctx context.Context,runner systemio.Runner,f Family,prior,desired []Rule)error{
	return converge(ctx,runner,f,prior,desired,false)
}

// Recover permits only an actual observed subset of exact prior/desired
// rules (e.g. a crash between delete and add), never foreign lookalikes.
func Recover(ctx context.Context,runner systemio.Runner,f Family,desired,prior []Rule)error{
	return converge(ctx,runner,f,desired,prior,true)
}

func converge(ctx context.Context,runner systemio.Runner,f Family,from,to []Rule,recovery bool)error{
	if runner==nil{return fmt.Errorf("nil runner")}
	a,err:=index(f,from);if err!=nil{return err}
	b,err:=index(f,to);if err!=nil{return err}
	got,err:=read(ctx,runner,f);if err!=nil{return err}
	if !recovery{if err=exact(f,got,from);err!=nil{return err}}else{
		for _,r:=range got{if a[r.Priority]!=r && b[r.Priority]!=r{return fmt.Errorf("unknown rule during recovery at %d",r.Priority)}}
	}
	current,err:=index(f,got);if err!=nil{return err}
	check:=func()error{
		actual,err:=read(ctx,runner,f);if err!=nil{return err}
		var want []Rule;for _,r:=range current{want=append(want,r)}
		return exact(f,actual,want)
	}
	write:=func(r Rule,op string)error{
		if err:=check();err!=nil{return err}
		if _,err:=runner.Run(ctx,"ip",command(r,op)...);err!=nil{return fmt.Errorf("%s %s priority %d: %w",f,op,r.Priority,err)}
		if op=="del"{delete(current,r.Priority)}else{current[r.Priority]=r}
		return check()
	}
	// Delete only differing exact entries, then add missing desired entries.
	// The enclosing transaction must hold the guard during this window.
	for _,r:=range sorted(got){if b[r.Priority]!=r{if err=write(r,"del");err!=nil{return err}}}
	for _,r:=range sorted(to){if current[r.Priority]!=r{if err=write(r,"add");err!=nil{return err}}}
	return check()
}
