package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

func assertPartialDone(t *testing.T,f recoveryFixture,q PartialRemovalPlan){
 t.Helper()
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,q.After){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
 for _,c:=range q.Before.Kernel.Chains{if _,ok:=f.k.tables[c.Binary+"/"+c.Table].chains[c.Name];ok{t.Fatal("old chain remains",c.Name)}}
 for _,c:=range q.Firewall.Temporary{if _,ok:=f.k.tables[c.Binary+"/"+c.Table].chains[c.Name];ok{t.Fatal("guard remains",c.Name)}}
 for _,c:=range q.Firewall.Final{tab:=f.k.tables[c.Binary+"/"+c.Table];if !reflect.DeepEqual(tab.chains[c.Name],c.Rules)||len(tab.chains[tab.parent])==0||strings.Join(tab.chains[tab.parent][0]," ")!="-j "+c.Name{t.Fatal("desired chain not first",c.Name)}}
 if e=q.After.Kernel.Ledger.Verify(mustRuleRead(t,f,"-4"),mustRuleRead(t,f,"-6"));e!=nil{t.Fatal(e)}
 if !reflect.DeepEqual(f.k.nativeBase,map[string]string{"192.0.2.11":"wgc2"}){t.Fatal("native base changed",f.k.nativeBase)}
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
