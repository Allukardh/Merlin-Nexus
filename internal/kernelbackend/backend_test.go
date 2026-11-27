package kernelbackend

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/ipv6"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
)

type fakeKernel struct {
	t *testing.T
	rules map[kernelrules.Family]map[int]kernelrules.Rule
	chains map[string]firewall.Chain
	parents map[string][]string
	fail6 bool
	writes int
}
func newKernel(t *testing.T)*fakeKernel{
	return &fakeKernel{t:t,rules:map[kernelrules.Family]map[int]kernelrules.Rule{kernelrules.V4:{},kernelrules.V6:{}},
		chains:map[string]firewall.Chain{},parents:map[string][]string{}}
}
func parent(c firewall.Chain)string{return c.Binary+"/"+c.Table+"/"+c.Parent}
func(k *fakeKernel)Inspect(_ context.Context,c firewall.Chain)(firewall.Observation,error){
	var out firewall.Observation
	if _,ok:=k.chains[c.Name];!ok{return out,nil}
	out.Exists,out.Complete,out.PrefixLength=true,true,len(c.Rules)
	for i,v:=range k.parents[parent(c)]{if v==c.Name{out.Attached,out.Position,out.First=true,i+1,i==0}}
	return out,nil
}
func(k *fakeKernel)StageTracked(_ context.Context,c firewall.Chain)(bool,error){
	if _,ok:=k.chains[c.Name];ok{return false,errors.New("foreign chain")}
	k.chains[c.Name]=c;return true,nil
}
func(k *fakeKernel)AttachFirst(ctx context.Context,c firewall.Chain)error{
	o,_:=k.Inspect(ctx,c);if !o.Exists{return errors.New("missing chain")}
	if o.Attached{if o.First{return nil};return errors.New("not first")}
	k.parents[parent(c)]=append([]string{c.Name},k.parents[parent(c)]...)
	return nil
}
func(k *fakeKernel)Detach(ctx context.Context,c firewall.Chain)error{
	o,_:=k.Inspect(ctx,c);if !o.Exists{return errors.New("missing chain")}
	if !o.Attached{return nil}
	p:=k.parents[parent(c)]
	k.parents[parent(c)]=append(p[:o.Position-1],p[o.Position:]...)
	return nil
}
func(k *fakeKernel)RemoveDetached(ctx context.Context,c firewall.Chain)error{
	o,_:=k.Inspect(ctx,c);if o.Attached{return errors.New("attached cleanup")}
	delete(k.chains,c.Name);return nil
}
func(k *fakeKernel)guarded()bool{
	for _,name:=range []string{"NX4TX","NX6TX"}{
		c,ok:=k.chains[name];if !ok{return false}
		o,_:=k.Inspect(context.Background(),c);if !o.Attached||o.Position>2{return false}
	}
	return true
}
func(k *fakeKernel)Run(_ context.Context,name string,args ...string)(string,error){
	if name!="ip"||len(args)<3||args[1]!="rule"{return "",errors.New("unexpected command")}
	f:=kernelrules.Family(args[0])
	rules,ok:=k.rules[f];if !ok{return "",errors.New("bad family")}
	if args[2]=="show"{
		var rows []string
		for _,r:=range rules{
			mark:="";if f==kernelrules.V6{mark=fmt.Sprintf(" fwmark 0x%x/0xf0000",r.Mark)}
			rows=append(rows,fmt.Sprintf("%d: from %s%s lookup %s",r.Priority,r.Source,mark,r.Table))
		}
		sort.Strings(rows)
		return "0: from all lookup local\n"+strings.Join(rows,"\n")+"\n32766: from all lookup main",nil
	}
	k.writes++
	if !k.guarded(){k.t.Fatal("policy mutation without both guards")}
	if len(args)<9||args[3]!="pref"||args[5]!="from"{return "",errors.New("bad policy command")}
	n,e:=strconv.Atoi(args[4]);if e!=nil{return "",e}
	r:=kernelrules.Rule{Family:f,Priority:n,Source:args[6],Table:args[len(args)-1]}
	if f==kernelrules.V6{
		if len(args)!=11||args[7]!="fwmark"||args[9]!="lookup"{return "",errors.New("bad IPv6 selectors")}
		m,e:=strconv.ParseUint(strings.Split(args[8],"/")[0],0,32);if e!=nil{return "",e};r.Mark=int(m)
	}else if len(args)!=9||args[7]!="lookup"{return "",errors.New("bad IPv4 selectors")}
	if err:=r.Validate();err!=nil{return "",err}
	switch args[2]{
	case "add":
		if f==kernelrules.V6&&k.fail6{k.fail6=false;return "",errors.New("injected IPv6 add failure")}
		if _,exists:=rules[n];exists{return "",errors.New("priority exists")};rules[n]=r
	case "del":
		if rules[n]!=r{return "",errors.New("foreign delete")};delete(rules,n)
	default:return "",errors.New("bad operation")
	}
	return "",nil
}
type fakeObserver struct{ k *fakeKernel; state State; failPersist bool; preflights int }
func(o *fakeObserver)Preflight(_ context.Context,_ routing.Transition)error{o.preflights++;return nil}
func(o *fakeObserver)Verify(_ context.Context,s State)error{
	raw4,_:=o.k.Run(context.Background(),"ip","-4","rule","show")
	raw6,_:=o.k.Run(context.Background(),"ip","-6","rule","show")
	return s.Ledger.Verify(raw4,raw6)
}
func(o *fakeObserver)Persist(_ context.Context,s State)error{
	if o.failPersist{o.failPersist=false;return errors.New("injected state failure")}
	o.state=s;return nil
}
func project(t *testing.T,dest string)routing.KernelProjection{
	t.Helper()
	tg,err:=ipv6.BuildEffectiveTargets([]inventory.Host{{IPv4:"192.0.2.10",MAC:"02:00:00:00:00:10",Interface:dest}},"ppp0")
	if err!=nil{t.Fatal(err)}
	p:=routing.KernelProjection{IPv4ExpectedEgress:map[string]string{"192.0.2.10":dest},IPv4Overrides:map[string]string{},IPv6Targets:tg}
	if dest=="wan"{p.IPv4ExpectedEgress["192.0.2.10"]="ppp0";p.IPv4Overrides["192.0.2.10"]="main"}else if dest!="wgc1"{p.IPv4Overrides["192.0.2.10"]=dest}
	return p
}
func request(prior State,old,next routing.KernelProjection)Request{
	return Request{Transition:routing.Transition{IntentFingerprint:"fixture",Previous:projectedAssignments(old),Desired:projectedAssignments(next)},
		Prior:prior,OldProjection:old,NewProjection:next,LAN:firewall.LAN{Interface:"br0",Local4:[]string{"192.0.2.0/24"}}}
}
func setup(t *testing.T)(control.Controller,*fakeKernel,*fakeObserver){
	t.Helper()
	d:=filepath.Join(t.TempDir(),"runtime");if err:=os.Mkdir(d,0700);err!=nil{t.Fatal(err)}
	k:=newKernel(t);o:=&fakeObserver{k:k}
	return control.Controller{LockPath:filepath.Join(d,"lock"),Journal:control.Store{Path:filepath.Join(d,"tx")}},k,o
}
func checkClean(t *testing.T,c control.Controller,k *fakeKernel,o *fakeObserver,dest string){
	t.Helper()
	if len(o.state.Assignments)!=1||o.state.Assignments[0].Destination!=dest{t.Fatalf("state=%+v",o.state)}
	if _,ok:=k.chains["NX4TX"];ok{t.Fatal("temporary IPv4 retained")}
	if _,ok:=k.chains["NX6TX"];ok{t.Fatal("temporary IPv6 retained")}
	if len(k.chains)!=3{t.Fatalf("unexpected chains: %v",k.chains)}
	if r,err:=c.Journal.Load();err!=nil||r!=nil{t.Fatalf("journal=%+v %v",r,err)}
	if err:=o.Verify(context.Background(),o.state);err!=nil{t.Fatal(err)}
}
func TestIntegratedVPNWANAndRollback(t *testing.T){
	c,k,o:=setup(t);ctx:=context.Background()
	empty:=routing.KernelProjection{}
	vpn,wan:=project(t,"wgc1"),project(t,"wan")
	out,err:=Run(ctx,c,k,k,o,request(State{},empty,vpn))
	if err!=nil||!out.Committed{t.Fatalf("install %+v %v",out,err)}
	checkClean(t,c,k,o,"wgc1")
	out,err=Run(ctx,c,k,k,o,request(o.state,vpn,wan))
	if err!=nil||!out.Committed{t.Fatalf("WAN %+v %v",out,err)}
	checkClean(t,c,k,o,"wan")
	k.fail6=true
	out,err=Run(ctx,c,k,k,o,request(o.state,wan,vpn))
	if err==nil||!out.RolledBack||out.RecoveryRequired{t.Fatalf("failure %+v %v",out,err)}
	checkClean(t,c,k,o,"wan")
	o.failPersist=true
	out,err=Run(ctx,c,k,k,o,request(o.state,wan,vpn))
	if err==nil||!out.RolledBack||out.RecoveryRequired{t.Fatalf("state failure %+v %v",out,err)}
	checkClean(t,c,k,o,"wan")
	out,err=Run(ctx,c,k,k,o,request(o.state,wan,vpn))
	if err!=nil||!out.Committed{t.Fatalf("return %+v %v",out,err)}
	checkClean(t,c,k,o,"wgc1")
}
func TestIntegratedRefusesForeignChainBeforeWrites(t *testing.T){
	c,k,o:=setup(t)
	k.chains["NX6FA"]=firewall.Chain{Name:"NX6FA"}
	out,err:=Run(context.Background(),c,k,k,o,request(State{},routing.KernelProjection{},project(t,"wgc1")))
	if err==nil||out.Committed||k.writes!=0||len(k.chains)!=1{t.Fatalf("out=%+v err=%v",out,err)}
}
