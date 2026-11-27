package cycle

import(
 "context"
 "errors"
 "encoding/json"
 "os"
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

func TestExpandedRetirementAllOverlayRollback(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=expandedExecutionFixture(t,"overlay")
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 r.onRoute=func(args []string)(string,bool){
  if len(f.k.rules["-6"])==0&&args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true}
  return "",false
 }
 if out,e:=g.RetireExpanded(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"retire_verify")
 if j.RetirementMode!=control.RetirementRestorable{t.Fatal(j.RetirementMode)}
 r.onRoute=nil
 f.k.nativeReturnWrong6=true
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x)}()
 _,x=expandedPending(t,f,"retire_rollback")
 if !f.k.guarded()||len(f.k.rules["-4"])!=2||len(f.k.rules["-6"])!=0{t.Fatal("mixed rollback boundary")}
 n:=f.k.writes
 if _,e:=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("forward consumed rollback",e)}
 f.k.priorRouteWrong6=true
 if out,e:=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Restored||!f.k.guarded(){t.Fatal(out,e)}
 _,x=expandedPending(t,f,"retire_rollback")
 f.k.priorRouteWrong6=false
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected release interruption")}}();_,_=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x)}()
 _,x=expandedPending(t,f,"retire_rollback_release")
 out,e:=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);if e!=nil||!out.Restored||!out.Complete{t.Fatal(out,e)}
 assertRepairExact(t,f,prior)
 if files.raw!=expandedZero||len(f.k.nativeBase)!=0{t.Fatal("native edit reverted")}
 f.k.nativeReturnWrong6=false;f.k.now=1910
 i,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||i.Record==nil{t.Fatal(i,e)}
 _,want,e:=DecodeExpandedRetirement(*i.Record);if e!=nil{t.Fatal(e)}
 if v,e:=g.RetireExpanded(ctx,f.ctl,p);e!=nil||!v.Complete||!v.Committed{t.Fatal(v,e)}
 assertExpandedIdle(t,f,files,want)
}
func TestExpandedRetirementRepeatedForwardInterruptions(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=expandedExecutionFixture(t,"mixed")
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RetireExpanded(ctx,f.ctl,p)}()
 j,x:=expandedPending(t,f,"retire_rules");_,want,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
 if !f.k.guarded()||len(f.k.rules["-4"])!=0||len(f.k.rules["-6"])!=1{t.Fatal("expected guarded mixed ledger")}
 n:=f.k.writes
 raw:=files.raw;files.raw=firstHost
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed intent accepted",e)}
 files.raw=raw
 f.k.rules["-6"][12105]=[]string{"from","all","fwmark","0x50000/0xf0000","lookup","wgc5"}
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("foreign rule accepted",e)}
 delete(f.k.rules["-6"],12105)
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost guard accepted",e)}
 if e=(firewall.Driver{Runner:f.k}).AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="PREROUTING";f.k.crashJump=prior.Kernel.Chains[2].Name
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected detach interruption")}}();_,_=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x)}()
 _,x=expandedPending(t,f,"retire_detach")
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected release interruption")}}();_,_=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x)}()
 j,x=expandedPending(t,f,"retire_release")
 if st,e:=f.store.Load(integrationBoot);e!=nil||st==nil||!reflect.DeepEqual(*st,want){t.Fatal("idle not committed before release",st,e)}
 n=f.k.writes
 if _,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("idle rollback accepted",e)}
 f.k.nativeReturnWrong6=true
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("unverified remaining release",e)}
 f.k.nativeReturnWrong6=false
 f.k.crashBinary="ip6tables";f.k.crashOperation="-X";f.k.crashChain=j.Firewall.Before[2].Name;f.k.crashJump=""
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected cleanup interruption")}}();_,_=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x)}()
 _,x=expandedPending(t,f,"retire_cleanup")
 out,e:=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertExpandedIdle(t,f,files,want)
}

func TestExpandedRetirementEarlyAndPersistBoundaries(t *testing.T){
 ctx:=context.Background()
 for _,phase:=range []string{"retire_prepare","retire_guard","retire_release"}{t.Run(phase,func(t *testing.T){
  f,files,g,p,prior:=expandedExecutionFixture(t,"native")
  switch phase{
  case "retire_prepare":f.k.crashBinary="ip6tables";f.k.crashOperation="-N";f.k.crashChain="NX6TX"
  case "retire_guard":f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
  case "retire_release":f.k.crashBinary="iptables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX4TX"
  }
  func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RetireExpanded(ctx,f.ctl,p)}()
  j,x:=expandedPending(t,f,phase);_,want,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
  st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatal(e)}
  if phase=="retire_release"{
   if !reflect.DeepEqual(*st,want)||!f.k.guarded(){t.Fatal("persisted side not protected")}
   // Simulate a crash after Save but before recording release phase.
   j.Phase="retire_persist";if e=f.ctl.Journal.Save(j);e!=nil{t.Fatal(e)}
   j,x=expandedPending(t,f,"retire_persist")
  }else if !reflect.DeepEqual(*st,prior){t.Fatal("prior changed prematurely")}
  n:=f.k.writes
  j.UpdatedUnix++
  raw,e:=json.Marshal(j);if e!=nil{t.Fatal(e)}
  if e=os.WriteFile(f.ctl.Journal.Path,raw,0600);e!=nil{t.Fatal(e)}
  if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("same-phase substituted journal accepted",e)}
  x,e=control.RecordFingerprint(j);if e!=nil{t.Fatal(e)}
  out,e:=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x)
  if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
  assertExpandedIdle(t,f,files,want)
 })}
}
func TestExpandedRetirementSingleHostEntries(t *testing.T){
 ctx:=context.Background()
 f,files,g,p:=intentExecutionFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300
 if v,e:=g.RetireExpanded(ctx,f.ctl,p);e!=nil||!v.Complete||!v.Committed{t.Fatal(v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!st.Idle{t.Fatal(st,e)}
 assertRetired(t,f,files,*st)
 f,files,g,p,_=retireFixture(t)
 if v,e:=g.RetireExpanded(ctx,f.ctl,p);e!=nil||!v.Complete||!v.Committed{t.Fatal(v,e)}
 st,e=f.store.Load(integrationBoot);if e!=nil||st==nil||!st.Idle{t.Fatal(st,e)}
 assertRetired(t,f,files,*st)
}
type expandedRuleInterruptionRunner struct{
 k *fullKernel
 onRule func(string)
}
func(r *expandedRuleInterruptionRunner)Run(ctx context.Context,cmd string,args ...string)(string,error){
 v,e:=r.k.Run(ctx,cmd,args...)
 if e==nil&&cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&(args[2]=="del"||args[2]=="add")&&r.onRule!=nil{r.onRule(args[2])}
 return v,e
}
func TestExpandedRetirementRechecksGuardBetweenOverlayDeletions(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=expandedExecutionFixture(t,"overlay")
 r:=&expandedRuleInterruptionRunner{k:f.k};g.Runner=r
 r.onRule=func(op string){
  if op!="del"{return}
  r.onRule=nil
  // Emulate an external firmware writer removing a guard jump after
  // the first successful IPv4 deletion. No second rule may be deleted.
  tab:=f.k.tables["ip6tables/filter"]
  tab.chains[tab.parent]=tab.chains[tab.parent][1:]
 }
 out,e:=g.RetireExpanded(ctx,f.ctl,p)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed||len(f.k.rules["-4"])!=1||len(f.k.rules["-6"])!=1{t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"retire_rules")
 n:=f.k.writes
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost guard accepted",e)}
 if e=(firewall.Driver{Runner:f.k}).AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 if out,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
}

func TestExpandedRollbackRechecksGuardBetweenOverlayRestorations(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=expandedExecutionFixture(t,"overlay")
 proof:=&retirementProofRunner{k:f.k};g.Runner=proof
 proof.onRoute=func(args []string)(string,bool){
  if len(f.k.rules["-6"])==0&&args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true}
  return "",false
 }
 if out,e:=g.RetireExpanded(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 _,x:=expandedPending(t,f,"retire_verify")
 r:=&expandedRuleInterruptionRunner{k:f.k};g.Runner=r
 r.onRule=func(op string){
  if op!="add"{return}
  r.onRule=nil
  tab:=f.k.tables["ip6tables/filter"]
  tab.chains[tab.parent]=tab.chains[tab.parent][1:]
 }
 out,e:=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Restored||len(f.k.rules["-4"])!=1||len(f.k.rules["-6"])!=0{t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"retire_rollback")
 n:=f.k.writes
 if _,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("lost rollback guard accepted",e)}
 if e=(firewall.Driver{Runner:f.k}).AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 proof.onRoute=func(args []string)(string,bool){
  if args[0]=="-6"&&args[5]=="2001:db8::11"&&args[9]!="0x0"{return "2606:4700:4700::1111 dev ppp0",true}
  return "",false
 }
 g.Runner=proof
 if out,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Restored||!f.k.guarded(){t.Fatal("second prior route failed",out,e)}
 _,x=expandedPending(t,f,"retire_rollback")
 proof.onRoute=nil
 f.k.nativeReturnWrong6=true
 out,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x)
 if e!=nil||!out.Restored||!out.Complete{t.Fatal(out,e)}
 assertRepairExact(t,f,prior)
 if files.raw!=expandedZero{t.Fatal("native intent changed")}
}

func TestExpandedEntriesRefuseLegacyRetirement(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 j,x:=expandedPending(t,f,"retire_verify");_,want,e:=DecodeRetirement(j);if e!=nil{t.Fatal(e)}
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 n:=f.k.writes
 if _,e=g.ResumeExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n||len(r.calls)!=0{t.Fatal("expanded resume consumed legacy",e)}
 if _,e=g.RollbackExpandedRetirementObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n||len(r.calls)!=0{t.Fatal("expanded rollback consumed legacy",e)}
 if _,e=g.RetireExpanded(ctx,f.ctl,p);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n||len(r.calls)!=0{t.Fatal("new expanded work over pending legacy",e)}
 f.k.nativeReturnWrong6=false
 out,e:=g.ResumeRetirementObserved(ctx,f.ctl,p,x);if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertRetired(t,f,files,want)
}

func TestExpandedRetirementObservedInitialBinding(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=expandedExecutionFixture(t,"mixed")
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 if i.Proposal.Action!="plan_expanded_retirement"||i.CommittedDigest==""{t.Fatal(i)}
 n:=f.k.writes
 for _,mutate:=range []func(*LifecycleInspection){
  func(v *LifecycleInspection){v.BootID="wrong"},
  func(v *LifecycleInspection){v.CommittedDigest="wrong"},
  func(v *LifecycleInspection){v.IntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.CommittedIntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.LAN.Interface="wrong"},
  func(v *LifecycleInspection){v.PendingDigest="unexpected"},
  func(v *LifecycleInspection){v.Proposal.NeedsSample=true},
 }{
  v:=i;mutate(&v)
  if out,e:=g.RetireExpandedObserved(ctx,f.ctl,p,v);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 }
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 files.raw+="<0>Unrelated>192.0.2.99>>WGC3"
 if out,e:=g.RetireExpandedObserved(ctx,f.ctl,p,i);e==nil||out.Complete||f.k.writes!=n{t.Fatal("changed native observation accepted",out,e)}
 files.raw=expandedZero;f.k.now=1910
 q,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||q.Record==nil{t.Fatal(q,e)}
 _,want,e:=DecodeExpandedRetirement(*q.Record);if e!=nil{t.Fatal(e)}
 out,e:=g.RetireExpandedObserved(ctx,f.ctl,p,i)
 if e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertExpandedIdle(t,f,files,want)
}

func TestExpandedRecoveryBoundObservation(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,_:=expandedExecutionFixture(t,"mixed")
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RetireExpanded(ctx,f.ctl,p)}()
 j,_:=expandedPending(t,f,"retire_rules");_,want,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_expanded_retirement"{t.Fatal(i,e)}
 n:=f.k.writes
 for _,mutate:=range []func(*LifecycleInspection){
  func(v *LifecycleInspection){v.BootID="wrong"},
  func(v *LifecycleInspection){v.PendingPhase="retire_verify"},
  func(v *LifecycleInspection){v.PendingDigest="wrong"},
  func(v *LifecycleInspection){v.CommittedDigest="wrong"},
  func(v *LifecycleInspection){v.CommittedIntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.IntentFingerprint="wrong"},
  func(v *LifecycleInspection){v.LAN.Interface="wrong"},
  func(v *LifecycleInspection){v.Proposal.NeedsSample=true},
 }{
  v:=i;mutate(&v)
  if out,e:=g.ResumeExpandedRetirementBound(ctx,f.ctl,p,v);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 }
 if j2,e:=f.ctl.Journal.Load();e!=nil||j2==nil||!reflect.DeepEqual(j,*j2){t.Fatal("journal changed",e)}
 if out,e:=g.ResumeExpandedRetirementBound(ctx,f.ctl,p,i);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertExpandedIdle(t,f,files,want)
}
func TestExpandedLifecycleRefusesLostGuardAndWrongCommittedSide(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=expandedExecutionFixture(t,"mixed")
 f.k.crashDelete6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RetireExpanded(ctx,f.ctl,p)}()
 j,_:=expandedPending(t,f,"retire_rules");_,idle,e:=DecodeExpandedRetirement(j);if e!=nil{t.Fatal(e)}
 i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="recover_expanded_retirement"{t.Fatal(i,e)}
 d:=firewall.Driver{Runner:f.k}
 if e=d.Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if i,e=g.InspectLifecycle(ctx,f.ctl,p);e!=nil||i.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatal(i,e)}
 if e=d.AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 if e=f.store.Save(idle,integrationBoot);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if i,e=g.InspectLifecycle(ctx,f.ctl,p);e!=nil||i.Proposal.Action!="blocked"||f.k.writes!=n{t.Fatal(i,e)}
}
