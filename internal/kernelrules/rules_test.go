package kernelrules

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

func TestProjectionAllocationAndExactOwnership(t *testing.T){
	p:=routing.KernelProjection{IPv4Overrides:map[string]string{"192.0.2.10":"main"},IPv6Targets:[]ipv6.Target{{Destination:"wan",Priority:12106,Mark:0x60000}}}
	l,err:=Build(p,Ledger{});if err!=nil{t.Fatal(err)}
	r:=l.IPv4[0]
	raw4:=fmt.Sprintf("0: from all lookup local\n%d: from 192.0.2.10 lookup main\n32766: from all lookup main",r.Priority)
	raw6:="0: from all lookup local\n12106: from all fwmark 0x60000/0xf0000 lookup main\n32766: from all lookup main"
	if err=l.Verify(raw4,raw6);err!=nil{t.Fatal(err)}
	for _,bad:=range []string{raw4+"\n"+fmt.Sprintf("%d: from 192.0.2.10 lookup main",r.Priority),strings.Replace(raw4,"lookup main\n","lookup main suppress_prefixlength 0\n",1)}{
		if err=l.Verify(bad,raw6);err==nil{t.Fatal("accepted foreign selector or duplicate")}
	}
	if err=(Ledger{}).Verify(raw4,raw6);err==nil{t.Fatal("adopted existing rule without ledger")}
	p.IPv4Overrides["192.0.2.10"]="wgc2"
	next,err:=Build(p,l);if err!=nil || next.IPv4[0].Priority!=r.Priority{t.Fatalf("%+v %v",next,err)}
}

type fakeIP struct{ rules map[int]Rule; failAdd bool; writes []string }
func (f *fakeIP) Run(_ context.Context,name string,args ...string)(string,error){
	if name!="ip"{return "",fmt.Errorf("unexpected command")}
	if len(args)==3 && args[1]=="rule" && args[2]=="show"{
		var rows []string
		for _,r:=range f.rules{if string(r.Family)==args[0]{rows=append(rows,fmt.Sprintf("%d: from %s lookup %s",r.Priority,r.Source,r.Table))}}
		sort.Strings(rows)
		return "0: from all lookup local\n"+strings.Join(rows,"\n")+"\n32766: from all lookup main",nil
	}
	f.writes=append(f.writes,strings.Join(args," "))
	if len(args)!=9 || args[0]!="-4" || args[3]!="pref" || args[5]!="from" || args[7]!="lookup"{return "",fmt.Errorf("not exact rule command: %v",args)}
	var n int;_,_=fmt.Sscan(args[4],&n)
	r:=Rule{Family:V4,Priority:n,Source:args[6],Table:args[8]}
	switch args[2]{
	case "del":
		if f.rules[n]!=r{return "",fmt.Errorf("refuse foreign")}
		delete(f.rules,n)
	case "add":
		if f.failAdd{f.failAdd=false;return "",fmt.Errorf("injected add failure")}
		if _,ok:=f.rules[n];ok{return "",fmt.Errorf("occupied")}
		f.rules[n]=r
	default:return "",fmt.Errorf("unexpected operation")
	}
	return "",nil
}
func TestExactMutationRecoveryAndForeignRefusal(t *testing.T){
	a:=Rule{Family:V4,Priority:9001,Source:"192.0.2.10",Table:"wgc1"}
	b:=a;b.Table="wgc2"
	f:=&fakeIP{rules:map[int]Rule{9001:a},failAdd:true}
	ctx:=context.Background()
	if err:=Reconcile(ctx,f,V4,[]Rule{a},[]Rule{b});err==nil{t.Fatal("expected injected failure")}
	if len(f.rules)!=0{t.Fatalf("expected partial state: %+v",f.rules)}
	if err:=Recover(ctx,f,V4,[]Rule{b},[]Rule{a});err!=nil || f.rules[9001]!=a{t.Fatalf("recovery: %v %+v",err,f.rules)}
	foreign:=a;foreign.Table="main";f.rules[9001]=foreign
	n:=len(f.writes)
	if err:=Recover(ctx,f,V4,[]Rule{b},[]Rule{a});err==nil || len(f.writes)!=n{t.Fatal("foreign rule modified")}
}
