package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func retireFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p:=overlayIntentFixture(t)
 old,e:=f.store.Load(integrationBoot);if e!=nil||old==nil{t.Fatal(e)}
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1600
 return f,files,g,p,*old
}
func assertRetired(t *testing.T,f recoveryFixture,files *changingFiles,want runtime.Record){
 t.Helper()
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,want)||!st.Idle{t.Fatalf("idle state %+v %v",st,e)}
 if len(f.k.rules["-4"])+len(f.k.rules["-6"])!=0{t.Fatal("reserved policy remains")}
 for _,tab:=range f.k.tables{for n:=range tab.chains{if strings.HasPrefix(n,"NX"){t.Fatal("Nexus chain remains",n)}};if !reflect.DeepEqual(tab.chains[tab.parent],[][]string{{"-j","NATIVE"}}){t.Fatal("native parent changed")}}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("journal %+v %v",j,e)}
 if files.raw!="<0>Online>192.0.2.10>>WGC1"{t.Fatal("Director modified")}
 n:=f.k.writes
 rep:=doctor.Read(context.Background(),f.k,files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:f.gate.Hooks},f.k.now)
 if !rep.ChecksPassed||rep.State!="idle"||rep.Forwarding!=nil||f.k.writes!=n{t.Fatalf("idle doctor %+v",rep)}
}
func TestRetirementCleanCommit(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=retireFixture(t)
 rec,e:=(retirementGate{g,p}).Prepare(ctx);if e!=nil{t.Fatal(e)}
 _,want,e:=DecodeRetirement(rec);if e!=nil{t.Fatal(e)}
 out,e:=g.Retire(ctx,f.ctl,p,false)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRetired(t,f,files,want)
 n:=f.k.writes
 v,e:=g.MetadataGate.EnterIdle(ctx,f.ctl,p);if e!=nil||v.Action!="idle_unchanged"||f.k.writes!=n{t.Fatalf("%+v %v",v,e)}
}
func TestRetirementNativeMismatchRetainsGuardsAndResumes(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 out,e:=g.Retire(ctx,f.ctl,p,false)
 if !errors.Is(e,control.ErrRecoveryRequired)||out.Committed{t.Fatalf("%+v %v",out,e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="retire_verify"{t.Fatalf("%+v %v",j,e)}
 if !f.k.guarded(){t.Fatal("guards not retained")}
 a,want,e:=DecodeRetirement(*j);if e!=nil||!reflect.DeepEqual(a,prior){t.Fatal("retirement evidence",e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatal("prior state changed",e)}
 n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("ordinary recovery accepted",e)}
 f.k.nativeReturnWrong6=false
 raw:=files.raw;files.raw+="<0>Other>192.0.2.11>>WGC1"
 if _,e=g.Retire(ctx,f.ctl,p,true);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("changed intent accepted",e)}
 files.raw=raw;f.k.now=1610
 out,e=g.Retire(ctx,f.ctl,p,true)
 if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
 assertRetired(t,f,files,want)
}
func TestRetirementInterruptedBoundaries(t *testing.T){
 for _,tc:=range []struct{phase,bin,op,chain,jump string}{
  {"retire_prepare","ip6tables","-N","NX6TX",""},
  {"retire_guard","ip6tables","-I","FORWARD","NX6TX"},
  {"retire_detach","ip6tables","-D","PREROUTING","NX6MB"},
  {"retire_release","ip6tables","-D","FORWARD","NX6TX"},
  {"retire_cleanup","ip6tables","-X","NX6MB",""},
 }{t.Run(tc.phase,func(t *testing.T){
  ctx:=context.Background();f,files,g,p,prior:=retireFixture(t)
  f.k.crashBinary=tc.bin;f.k.crashOperation=tc.op;f.k.crashChain=tc.chain;f.k.crashJump=tc.jump
  if tc.phase=="retire_detach"{f.k.crashJump=prior.Kernel.Chains[2].Name}
  if tc.phase=="retire_cleanup"{f.k.crashChain=prior.Kernel.Chains[2].Name}
  func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Retire(ctx,f.ctl,p,false)}()
  j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!=tc.phase{t.Fatalf("%+v %v",j,e)}
  _,want,e:=DecodeRetirement(*j);if e!=nil{t.Fatal(e)}
  out,e:=g.Retire(ctx,f.ctl,p,true);if e!=nil||!out.Committed||!out.Complete{t.Fatalf("%+v %v",out,e)}
  assertRetired(t,f,files,want)
 })}
}
func TestRetirementRejectsNativeOnlyAndUnknownPolicy(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300;n:=f.k.writes
 if _,e:=g.Retire(ctx,f.ctl,p,false);e==nil||f.k.writes!=n{t.Fatal("native-only retirement accepted",e)}
 f,_,g,p,_=retireFixture(t);n=f.k.writes
 f.k.tables["iptables/filter"].chains["NX4TX"]=nil
 if _,e:=g.Retire(ctx,f.ctl,p,false);e==nil||f.k.writes!=n{t.Fatal("unknown guard adopted",e)}
}
