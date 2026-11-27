package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
)

func assertPartialDone(t *testing.T,f recoveryFixture,q PartialRemovalPlan){
 t.Helper()
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,q.After){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 for _,c:=range q.Before.Kernel.Chains{if _,ok:=f.k.tables[c.Binary+"/"+c.Table].chains[c.Name];ok{t.Fatal("old chain remains",c.Name)}}
 for _,c:=range q.Firewall.Temporary{if _,ok:=f.k.tables[c.Binary+"/"+c.Table].chains[c.Name];ok{t.Fatal("guard remains",c.Name)}}
 for _,c:=range q.Firewall.Final{tab:=f.k.tables[c.Binary+"/"+c.Table];if !reflect.DeepEqual(tab.chains[c.Name],c.Rules)||len(tab.chains[tab.parent])==0||strings.Join(tab.chains[tab.parent][0]," ")!="-j "+c.Name{t.Fatal("desired chain not first",c.Name)}}
 if e=q.After.Kernel.Ledger.Verify(mustRuleRead(t,f,"-4"),mustRuleRead(t,f,"-6"));e!=nil{t.Fatal(e)}
 if !reflect.DeepEqual(f.k.nativeBase,q.After.Preferred){t.Fatal("native base changed",f.k.nativeBase)}
}
func mustRuleRead(t *testing.T,f recoveryFixture,family string)string{
 t.Helper();v,e:=f.k.Run(context.Background(),"ip",family,"rule","show");if e!=nil{t.Fatal(e)};return v
}
func TestPartialRemovalExecuteBothModes(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,a:=partialProofFixture(t,overlay)
  rr:=&retirementProofRunner{k:f.k};g.Runner=rr
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil||v.Plan==nil{t.Fatal(v,e)}
  raw:=files.raw
  f.k.now+=10
  out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)
  if e!=nil||!out.Complete||!out.Committed{t.Fatal(overlay,out,e)}
  assertPartialDone(t,f,*v.Plan)
  if files.raw!=raw||v.Plan.After.LastSampleUnix!=a.LastSampleUnix{t.Fatal("native intent or sample changed")}
  for _,c:=range rr.calls{if strings.HasPrefix(c,"ping"){t.Fatal("quality probe",c)}}
  i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||i.Proposal.Action!="plan_cycle"{t.Fatal(i,e)}
 }
}
func TestPartialRemovalObservedRefusesChangedProposal(t *testing.T){
 ctx:=context.Background();f,files,g,p,a:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 n:=f.k.writes;raw:=files.raw;files.raw=raw+"<0>Other>192.0.2.99>>WGC3"
 if out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 files.raw=raw
 f.k.now=1899
 if out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 f.k.now=1900
 f.k.nativeReturnWrong6=true
 if out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal(st,e)}
}
func TestPartialRemovalFailureAfterRuleDeletionKeepsGuards(t *testing.T){
 ctx:=context.Background();f,_,g,p,a:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 rr:=&abortMutationRunner{k:f.k};g.Runner=rr
 rr.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{rr.after=nil;f.k.nativeReturnWrong6=true}}
 out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"partial_verify")
 if len(j.PartialRemoval.Released)!=0{t.Fatal(j)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal(st,e)}
 n:=f.k.writes
 if out,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,"wrong");!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if out,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 f.k.nativeReturnWrong6=false
 if out,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertPartialDone(t,f,*v.Plan)
}

func TestPartialRemovalResumeAfterSuccessfulMutation(t *testing.T){
 ctx:=context.Background()
 for _,tc:=range []struct{phase,kind string;index int}{
  {"partial_guard","guard",0},{"partial_swap","attach",0},{"partial_swap","detach",1},{"partial_rules","rule",0},{"partial_release","release",0},{"partial_cleanup","cleanup",0},
 }{t.Run(tc.kind,func(t *testing.T){
  f,_,g,p,_:=partialProofFixture(t,true)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  rec:=*v.Record
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  matches:=func(cmd string,args []string)bool{
   if tc.kind=="rule"{return cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"}
   if len(args)<4{return false}
   switch tc.kind{
   case "guard":return cmd=="iptables"&&args[2]=="-I"&&args[len(args)-1]==rec.Firewall.After.Temporary[0].Name
   case "attach":return cmd=="iptables"&&args[2]=="-I"&&args[len(args)-1]==rec.Firewall.After.Final[0].Name
   case "detach":return cmd=="iptables"&&args[2]=="-D"&&args[len(args)-1]==rec.Firewall.Before[0].Name
   case "release":return cmd=="iptables"&&args[2]=="-D"&&args[len(args)-1]==rec.Firewall.After.Temporary[0].Name
   case "cleanup":return cmd=="iptables"&&args[2]=="-X"&&args[3]==rec.Firewall.Before[0].Name
   }
   return false
  }
  hits:=0;r.after=func(cmd string,args []string){if matches(cmd,args){hits++;panic("successful partial operation")}}
  func(){defer func(){if recover()!="successful partial operation"{t.Fatal("expected interruption",tc)}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,rec)}()
  j,x:=expandedPending(t,f,tc.phase)
  var receipts []control.StageEvidence
  switch tc.kind{case "guard":receipts=j.PartialRemoval.Guards;case "attach","detach":receipts=j.PartialRemoval.Swap;case "rule":receipts=j.PartialRemoval.Rules;case "release":receipts=j.PartialRemoval.Released;case "cleanup":receipts=j.PartialRemoval.Removed}
  if len(receipts)!=tc.index+1||receipts[tc.index].Status!="started"{t.Fatal(receipts)}
  n:=f.k.writes
  if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,"stale");!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  r.after=func(cmd string,args []string){if matches(cmd,args){hits++}}
  out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x)
  if e!=nil||!out.Committed||!out.Complete||hits!=1{t.Fatal(out,e,hits)}
  assertPartialDone(t,f,*v.Plan)
 })}
}
func TestPartialRemovalUnconfirmedCreationRefused(t *testing.T){
 ctx:=context.Background();f,_,g,p,a:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 name:=v.Record.Firewall.After.Final[0].Name
 r.after=func(cmd string,args []string){if cmd=="iptables"&&len(args)==4&&args[2]=="-N"&&args[3]==name{panic("unconfirmed creation")}}
 func(){defer func(){if recover()!="unconfirmed creation"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)}()
 j,x:=expandedPending(t,f,"partial_prepare")
 if len(j.Stages)!=1||j.Stages[0].Status!="started"{t.Fatal(j)}
 n:=f.k.writes;r.after=nil
 if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal(st,e)}
 if k,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(k,&j){t.Fatal(k,e)}
}

type partialPersistInterrupt struct{
 *partialRemovalGate
 after bool
}
func(t *partialPersistInterrupt)PersistPartial(ctx context.Context,r control.Record)error{
 if t.after{if e:=t.partialRemovalGate.PersistPartial(ctx,r);e!=nil{return e}}
 panic("partial persist interruption")
}
func TestPartialRemovalResumeAcrossPersistBoundary(t *testing.T){
 ctx:=context.Background()
 for _,after:=range []bool{false,true}{
  f,_,g,p,prior:=partialProofFixture(t,true)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  x,e:=control.RecordFingerprint(*v.Record);if e!=nil{t.Fatal(e)}
  gate:=&partialPersistInterrupt{&partialRemovalGate{g:g,c:f.ctl,p:p,expected:v.Record},after}
  func(){defer func(){if recover()!="partial persist interruption"{t.Fatal("expected persist interruption")}}();_,_=f.ctl.PartialRemovalObserved(ctx,g.Runner,gate,x,false)}()
  j,x:=expandedPending(t,f,"partial_persist")
  if !f.k.guarded()||len(j.PartialRemoval.Released)!=0{t.Fatal(j)}
  want:=prior;if after{want=v.Plan.After}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&want){t.Fatal(st,e)}
  n:=f.k.writes;f.k.nativeReturnWrong6=true
  if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  f.k.nativeReturnWrong6=false
  if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
  assertPartialDone(t,f,*v.Plan)
 }
}
func TestPartialRemovalStopsAfterLostCoverageOrNativeChange(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"guard","retained_rule","retained_chain","intent"}{t.Run(kind,func(t *testing.T){
  f,files,g,p,prior:=partialProofFixture(t,true)
  v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  d:=firewall.Driver{Runner:f.k}
  rec:=*v.Record
  raw:=files.raw;var undo func()
  r.after=func(cmd string,args []string){
   if cmd!="iptables"||len(args)<5||args[2]!="-I"||args[len(args)-1]!=rec.Firewall.After.Final[0].Name{return}
   r.after=nil
   switch kind{
   case "guard":
    c:=rec.Firewall.After.Temporary[1];if e:=d.Detach(ctx,c);e!=nil{t.Fatal(e)};undo=func(){if e:=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)}}
   case "retained_rule":
    v:=rec.After.IPv6[0];rows:=f.k.rules["-6"];old:=rows[v.Priority];delete(rows,v.Priority);undo=func(){rows[v.Priority]=old}
   case "retained_chain":
    c:=rec.Firewall.Before[2];if e:=d.Detach(ctx,c);e!=nil{t.Fatal(e)};undo=func(){if e:=d.AttachFirst(ctx,c);e!=nil{t.Fatal(e)}}
   case "intent":
    files.raw=raw+"<0>Other>192.0.2.99>>WGC3";undo=func(){files.raw=raw}
   }
  }
  out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,rec)
  if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||out.Committed||undo==nil{t.Fatal(out,e)}
  j,x:=expandedPending(t,f,"partial_swap")
  if len(j.PartialRemoval.Swap)!=1||j.PartialRemoval.Swap[0].Status!="started"{t.Fatal(j)}
  old,e:=d.Inspect(ctx,rec.Firewall.Before[0]);if e!=nil||!old.Attached{t.Fatal(old,e)}
  n:=f.k.writes
  if out,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  // Fixture-only restoration of external interference; never automatic.
  undo()
  if out,e=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
  assertPartialDone(t,f,*v.Plan)
 })}
}

func TestPartialRemovalCancelledContextAndCleanupAudit(t *testing.T){
 ctx,cancel:=context.WithCancel(context.Background());defer cancel()
 f,files,g,p,prior:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;cancel()}}
 out,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)
 if !errors.Is(e,context.Canceled)||!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||out.Committed||!f.k.guarded(){t.Fatal(out,e)}
 j,x:=expandedPending(t,f,"partial_rules")
 if len(j.PartialRemoval.Rules)!=1||j.PartialRemoval.Rules[0].Status!="started"{t.Fatal(j)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 raw:=files.raw
 old:=j.Firewall.Before[0]
 r.after=func(cmd string,args []string){
  if cmd==old.Binary&&len(args)>4&&args[2]=="-D"&&args[3]==old.Name{r.after=nil;files.raw=raw+"<0>Other>192.0.2.99>>WGC3"}
 }
 out,e=g.ResumePartialRemovalObserved(context.Background(),f.ctl,p,x)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Complete||!out.Committed{t.Fatal(out,e)}
 j,x=expandedPending(t,f,"partial_cleanup")
 if len(j.PartialRemoval.Removed)!=1||j.PartialRemoval.Removed[0].Status!="started"{t.Fatal(j)}
 obs,e:=(firewall.Driver{Runner:f.k}).Inspect(context.Background(),old)
 if e!=nil||!obs.Exists||obs.Attached||obs.PrefixLength!=len(old.Rules)-1{t.Fatal(obs,e)}
 n:=f.k.writes
 if out,e=g.ResumePartialRemovalObserved(context.Background(),f.ctl,p,x);!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 files.raw=raw
 if out,e=g.ResumePartialRemovalObserved(context.Background(),f.ctl,p,x);e!=nil||!out.Committed||!out.Complete{t.Fatal(out,e)}
 assertPartialDone(t,f,*v.Plan)
}
func TestPartialRemovalStartedAbsentStageCanResume(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=partialProofFixture(t,false)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 f.k.crashBinary="iptables";f.k.crashOperation="-N";f.k.crashChain=v.Record.Firewall.After.Final[0].Name
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected absent stage interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)}()
 j,x:=expandedPending(t,f,"partial_prepare")
 if len(j.Stages)!=1||j.Stages[0].Status!="started"{t.Fatal(j)}
 if out,e:=g.ResumePartialRemovalObserved(ctx,f.ctl,p,x);e!=nil||!out.Complete||!out.Committed{t.Fatal(out,e)}
 assertPartialDone(t,f,*v.Plan)
}

func TestPartialRemovalActualFourHostMatrix(t *testing.T){exercisePartialRemovalFourHost(t,false)}
func TestManualPartialRemovalFourHostMatrix(t *testing.T){exercisePartialRemovalFourHost(t,true)}
func exercisePartialRemovalFourHost(t *testing.T,manual bool){
 t.Helper()
 ctx:=context.Background()
 const third="<1>Third>192.0.2.12>>WGC1"
 const fourth="<1>Fourth>192.0.2.13>>WGC3"
 for _,tc:=range []struct{name string;switchPrior,removeThird,wanPrior bool;mode RetirementMode;del4,del6 int}{
  {"native_shared_mark",false,false,false,RetirementForwardOnly,0,1},
  {"mixed_native_overlay",true,false,false,RetirementForwardOnly,1,1},
  {"restorable_shared_mark",true,true,false,RetirementRestorable,2,0},
  {"retained_shared_wan",true,false,true,RetirementRestorable,2,0},
 }{t.Run(tc.name,func(t *testing.T){
  f,files,g,p:=cleanBootstrapFixture(t)
  f.k.extraHosts=true;f.k.thirdTunnel=true
  files.raw=firstHost+secondHost+third+fourth
  f.k.nativeBase["192.0.2.12"]="wgc1";f.k.nativeBase["192.0.2.13"]="wgc3"
  s:=intentSample(t,f,p,1000)
  i,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
  v,e:=g.Bootstrap(ctx,f.ctl,p,s,false,i);if e!=nil||!v.Complete{t.Fatal(v,e)}
  prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil||len(prior.Kernel.Assignments)!=4{t.Fatal(prior,e)}
  if tc.switchPrior{
   f.k.lost=true;f.k.allTunnelsLost=tc.wanPrior
   s=intentSample(t,f,p,1300);cur:=discovery.Read(ctx,f.k,files,1300)
   a:=preflight.Audit(ctx,f.k,cur,prior.Kernel.Ledger,prior.Kernel.Chains);if !a.Ready{t.Fatal(a.Issues)}
   q,e:=Prepare(p,integrationBoot,prior,s,cur,a.LAN,1300);if e!=nil||q.Action!="switch"{t.Fatal(q,e)}
   o:=&observer.Observer{Runner:f.k,Files:files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:g.Target4,Target6:g.Target6}
   req,e:=q.Request();if e!=nil{t.Fatal(e)}
   result,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req);if e!=nil||!result.Committed{t.Fatal(result,e)}
   prior,e=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(prior,e)}
   want:="wgc2";if tc.wanPrior{want="main"}
   if prior.Projection.IPv4Overrides["192.0.2.10"]!=want||prior.Projection.IPv4Overrides["192.0.2.12"]!=want{t.Fatal(prior)}
   if tc.wanPrior{for _,h:=range prior.Kernel.Assignments{if h.Destination!="wan"||prior.Projection.IPv4Overrides[h.IP]!="main"{t.Fatal("expected intentional WAN",h)}}}
   f.k.lost=false;f.k.allTunnelsLost=false
  }
  // Native Director edit is performed by the fixture, not Nexus.
  files.raw="<0>Online>192.0.2.10>>WGC1"+secondHost
  delete(f.k.nativeBase,"192.0.2.10")
  if tc.removeThird{
   files.raw+="<0>Third>192.0.2.12>>WGC1"+fourth
   delete(f.k.nativeBase,"192.0.2.12")
  }else{
   files.raw+=third+"<0>Fourth>192.0.2.13>>WGC3"
   delete(f.k.nativeBase,"192.0.2.13")
  }
  f.k.now=1900
  rr:=&retirementProofRunner{k:f.k};g.Runner=rr
  n:=f.k.writes
  advisory,e:=g.InspectPartialRemoval(ctx,f.ctl,p)
  if e!=nil||advisory.Record==nil||advisory.Plan==nil||!advisory.Routes.Complete||f.k.writes!=n{t.Fatal(advisory,e)}
  q:=*advisory.Plan
  if q.Scope.Mode!=tc.mode||len(q.Scope.Removed)!=2||len(q.Scope.Retained)!=2||len(q.Delete.IPv4)!=tc.del4||len(q.Delete.IPv6)!=tc.del6{t.Fatal(q)}
  for _,h:=range q.Scope.Retained{
   ip:=h.Assignment.IP
   if !reflect.DeepEqual(q.After.Decisions[ip],prior.Decisions[ip])||q.After.Preferred[ip]!=prior.Preferred[ip]||q.After.Projection.IPv4Overrides[ip]!=prior.Projection.IPv4Overrides[ip]{t.Fatal("retained history or policy changed",h)}
  }
  if tc.wanPrior&&(len(q.After.Kernel.Ledger.IPv6)!=1||q.After.Kernel.Ledger.IPv6[0].Table!="main"){t.Fatal("shared WAN rule lost",q)}
  raw:=files.raw
  if manual{
   obs,wire:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
   if !reflect.DeepEqual(wire.Initial.Removal.Plan,&q){t.Fatal("wire changed four-host proposal")}
   result,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,obs.Evidence,obs.Fingerprint)
   if e!=nil||!result.Complete||result.Forward==nil||!result.Forward.Committed||result.Reverse!=nil{t.Fatal(result,e)}
  }else{
   result,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*advisory.Record)
   if e!=nil||!result.Committed||!result.Complete{t.Fatal(result,e)}
  }
  assertPartialDone(t,f,q)
  if files.raw!=raw||q.After.LastSampleUnix!=prior.LastSampleUnix{t.Fatal("native intent or quality sample changed")}
  for _,cmd:=range rr.calls{if strings.HasPrefix(cmd,"ping"){t.Fatal("unexpected quality probe",cmd)}}
 })}
}
