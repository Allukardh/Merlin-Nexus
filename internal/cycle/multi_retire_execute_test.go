package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

const expandedZero="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"

func expandedExecutionFixture(t *testing.T,mode string)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 ctx:=context.Background()
 if mode=="mixed"{
  f,files,g,p,a:=removalFixture(t)
  files.raw=expandedZero;delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
  return f,files,g,p,a
 }
 f,files,g,p:=cleanBootstrapFixture(t)
 if mode=="overlay"{files.raw=firstHost+"<1>Other>192.0.2.11>>WGC1";f.k.nativeBase["192.0.2.11"]="wgc1"}
 s:=intentSample(t,f,p,1000)
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
 a,e:=f.store.Load(integrationBoot);if e!=nil||a==nil{t.Fatal(e)}
 if mode=="overlay"{
  f.k.lost=true;s=intentSample(t,f,p,1300)
  cur:=discovery.Read(ctx,f.k,files,1300)
  audit:=preflight.Audit(ctx,f.k,cur,a.Kernel.Ledger,a.Kernel.Chains);if !audit.Ready{t.Fatal(audit.Issues)}
  q,e:=Prepare(p,integrationBoot,a,s,cur,audit.LAN,1300);if e!=nil||q.Action!="switch"{t.Fatal(q,e)}
  o:=&observer.Observer{Runner:f.k,Files:files,Store:f.store,Hooks:g.Hooks,Clock:g.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:g.Target4,Target6:g.Target6}
  req,e:=q.Request();if e!=nil{t.Fatal(e)}
  v,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req);if e!=nil||!v.Committed{t.Fatal(v,e)}
  a,e=f.store.Load(integrationBoot);if e!=nil||a==nil||len(a.Kernel.Ledger.IPv4)!=2||len(a.Kernel.Ledger.IPv6)!=1{t.Fatal("expected real two-overlay policy",a,e)}
  f.k.lost=false
 }
 files.raw=expandedZero;delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 return f,files,g,p,*a
}
func expandedPending(t *testing.T,f recoveryFixture,phase string)(control.Record,string){
 t.Helper();j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!=phase{t.Fatal(j,e)}
 x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 return *j,x
}
func assertExpandedIdle(t *testing.T,f recoveryFixture,files *changingFiles,want runtime.Record){
 t.Helper()
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,want)||!st.Idle{t.Fatal(st,e)}
 if len(f.k.rules["-4"])+len(f.k.rules["-6"])!=0{t.Fatal("reserved rules remain")}
 for _,tab:=range f.k.tables{
  for n:=range tab.chains{if strings.HasPrefix(n,"NX"){t.Fatal("owned chain remains",n)}}
  if !reflect.DeepEqual(tab.chains[tab.parent],[][]string{{"-j","NATIVE"}}){t.Fatal("native jump changed")}
 }
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 if files.raw!=expandedZero{t.Fatal("native intent changed")}
}
func TestExpandedRetirementCompleteModes(t *testing.T){
 ctx:=context.Background()
 for _,mode:=range []string{"native","mixed","overlay"}{t.Run(mode,func(t *testing.T){
  f,files,g,p,_:=expandedExecutionFixture(t,mode)
  f.k.nativeBase["192.0.2.99"]="wgc1"
  r:=&retirementProofRunner{k:f.k};g.Runner=r
  i,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||i.Record==nil{t.Fatal(i,e)}
  wantMode:=control.RetirementForwardOnly;if mode=="overlay"{wantMode=control.RetirementRestorable}
  if i.Record.RetirementMode!=wantMode{t.Fatal(i.Record.RetirementMode)}
  _,want,e:=DecodeExpandedRetirement(*i.Record);if e!=nil{t.Fatal(e)}
  out,e:=g.RetireExpanded(ctx,f.ctl,p)
  if e!=nil||!out.Committed||!out.Complete{t.Fatal(out,e)}
  assertExpandedIdle(t,f,files,want)
  if f.k.nativeBase["192.0.2.99"]!="wgc1"{t.Fatal("unrelated native rule changed")}
  for _,v:=range r.calls{if strings.HasPrefix(v,"ping"){t.Fatal("packet probe",v)}}
 })}
}
func TestExpandedRetirementSecondHostFailureAndObservedResume(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=expandedExecutionFixture(t,"mixed")
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 // Inject only after cutover, never into the mandatory pre-cutover proof.
 r.onRoute=func(args []string)(string,bool){
  if len(f.k.rules["-6"])==0&&args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true}
  return "",false
 }
 out,e:=g.RetireExpanded(ctx,f.ctl,p)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||out.Complete||!f.k.guarded(){t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"retire_verify");_,want,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 n:=f.k.writes
 if _,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("forward-only rollback",e)}
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,"wrong");!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("stale digest",e)}
 if _,e=g.ResumeRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("legacy entry",e)}
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("wrong native proof",e)}
 r.onRoute=nil
 _,x=expandedPending(t,f,"retire_verify")
 out,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x)
 if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertExpandedIdle(t,f,files,want)
}
func TestExpandedRetirementCutoverProofRefusal(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=expandedExecutionFixture(t,"mixed")
 f.k.nativeReturnWrong6=true;n:=f.k.writes
 if out,e:=g.RetireExpanded(ctx,f.ctl,p);e==nil||out.Committed||f.k.writes!=n{t.Fatal(out,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 f.k.nativeReturnWrong6=false
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 r.onRoute=func(args []string)(string,bool){
  if f.k.guarded()&&args[0]=="-6"&&args[5]=="2001:db8::11"&&args[9]=="0x0"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true};return "",false
 }
 if out,e:=g.RetireExpanded(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 _,x:=expandedPending(t,f,"retire_guard")
 if len(f.k.rules["-4"])!=len(prior.Kernel.Ledger.IPv4)||len(f.k.rules["-6"])!=len(prior.Kernel.Ledger.IPv6){t.Fatal("cutover wrote ledger before proof")}
 n=f.k.writes
 if _,e:=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal(e)}
 r.onRoute=nil
 if out,e:=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete{t.Fatal(out,e)}
}
