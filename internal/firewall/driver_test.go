package firewall

import(
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"
)
type mockTable struct{ chains map[string][][]string; writes []string; failAppend bool }
func newTable()*mockTable{return &mockTable{chains:map[string][][]string{"FORWARD":{{"-j","NATIVE"}},"NATIVE":{}}}}
func(m *mockTable)Run(_ context.Context,bin string,args ...string)(string,error){
	if bin!="iptables"||len(args)<3||args[0]!="-t"||args[1]!="filter"{return "",fmt.Errorf("unexpected command")}
	args=args[2:]
	if args[0]=="-S"{
		out:="-P FORWARD ACCEPT\n"
		keys:=[]string{};for k:=range m.chains{if k!="FORWARD"{keys=append(keys,k)}};sort.Strings(keys)
		for _,k:=range keys{out+="-N "+k+"\n"}
		for k,rules:=range m.chains{for _,r:=range rules{out+="-A "+k+" "+strings.Join(r," ")+"\n"}}
		return out,nil
	}
	m.writes=append(m.writes,strings.Join(args," "))
	if len(args)<2{return "",fmt.Errorf("malformed command")}
	k:=args[1];rules,exists:=m.chains[k]
	switch args[0]{
	case "-N":
		if exists{return "",fmt.Errorf("already exists")};m.chains[k]=nil
	case "-A":
		if !exists{return "",fmt.Errorf("absent")}
		if m.failAppend{m.failAppend=false;return "",fmt.Errorf("injected append failure")}
		m.chains[k]=append(rules,append([]string(nil),args[2:]...))
	case "-I":
		if !exists||args[2]!="1"{return "",fmt.Errorf("bad insert")}
		m.chains[k]=append([][]string{append([]string(nil),args[3:]...)},rules...)
	case "-D":
		if !exists{return "",fmt.Errorf("absent")}
		for i,r:=range rules{if strings.Join(r," ")==strings.Join(args[2:]," "){m.chains[k]=append(rules[:i],rules[i+1:]...);return "",nil}}
		return "",fmt.Errorf("not exact")
	case "-X":
		if !exists||len(rules)!=0{return "",fmt.Errorf("nonempty/absent")};delete(m.chains,k)
	default:return "",fmt.Errorf("unexpected mutation")
	}
	return "",nil
}
func spec()Chain{return Chain{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4FA",Rules:[][]string{
	{"-i","br0","-m","mac","--mac-source","02:00:00:00:00:10","-d","192.0.2.0/24","-o","br0","-j","RETURN"},
	{"-i","br0","-m","mac","--mac-source","02:00:00:00:00:10","!","-o","wgc1","-j","DROP"},
}}}
func TestStageAttachDetachAndExactCleanup(t *testing.T){
	ctx:=context.Background();m:=newTable();d:=Driver{Runner:m};c:=spec()
	if err:=d.Stage(ctx,c);err!=nil{t.Fatal(err)}
	if o,err:=d.Inspect(ctx,c);err!=nil||!o.Complete||o.Attached{t.Fatalf("%+v %v",o,err)}
	if err:=d.AttachFirst(ctx,c);err!=nil{t.Fatal(err)}
	if err:=d.RemoveDetached(ctx,c);err==nil{t.Fatal("attached removal allowed")}
	if err:=d.Detach(ctx,c);err!=nil{t.Fatal(err)}
	if err:=d.RemoveDetached(ctx,c);err!=nil{t.Fatal(err)}
	if _,ok:=m.chains[c.Name];ok||len(m.chains["FORWARD"])!=1||strings.Join(m.chains["FORWARD"][0]," ")!="-j NATIVE"{t.Fatal(m.chains)}
	for _,w:=range m.writes{if strings.HasPrefix(w,"-F"){t.Fatal("flush used")}}
}
func TestForeignChainAndPartialStageRecovery(t *testing.T){
	ctx:=context.Background();m:=newTable();d:=Driver{Runner:m};c:=spec()
	m.chains[c.Name]=[][]string{{"-j","ACCEPT"}}
	if err:=d.Stage(ctx,c);err==nil||len(m.writes)!=0{t.Fatal("adopted foreign chain")}
	if err:=d.RemoveDetached(ctx,c);err==nil||len(m.writes)!=0{t.Fatal("removed foreign chain")}
	delete(m.chains,c.Name);m.failAppend=true
	if err:=d.Stage(ctx,c);err==nil{t.Fatal("failure not propagated")}
	if err:=d.RemoveDetached(ctx,c);err!=nil{t.Fatal(err)}
}
func TestCanonicalReorderAndExtraSelector(t *testing.T){
	c:=spec();want,err:=canonical(c.Rules[0]);if err!=nil{t.Fatal(err)}
	got,err:=canonical([]string{"-d","192.0.2.0/24","-i","br0","-o","br0","-m","mac","--mac-source","02:00:00:00:00:10","-j","RETURN"})
	if err!=nil||want!=got{t.Fatalf("%q %q %v",want,got,err)}
	if _,err=canonical(append(c.Rules[0],"-p","tcp"));err==nil{t.Fatal("extra selector accepted")}
}

func TestCheckedCleanupAuditsEveryDeletion(t *testing.T){
 ctx:=context.Background();m:=newTable();d:=Driver{Runner:m};c:=spec()
 if e:=d.Stage(ctx,c);e!=nil{t.Fatal(e)}
 n:=len(m.writes)
 if e:=d.RemoveDetachedChecked(ctx,c,nil);e==nil||len(m.writes)!=n{t.Fatal("missing audit accepted",e)}
 calls:=0
 stop:=fmt.Errorf("scope changed")
 audit:=func()error{calls++;if calls==2{return stop};return nil}
 if e:=d.RemoveDetachedChecked(ctx,c,audit);e!=stop||len(m.writes)!=n+1{t.Fatal(e,m.writes)}
 if o,e:=d.Inspect(ctx,c);e!=nil||!o.Exists||o.Attached||o.PrefixLength!=1{t.Fatal(o,e)}
 calls=0
 if e:=d.RemoveDetachedChecked(ctx,c,func()error{calls++;return nil});e!=nil||calls!=2{t.Fatal(e,calls)}
 if o,e:=d.Inspect(ctx,c);e!=nil||o.Exists{t.Fatal(o,e)}
}
