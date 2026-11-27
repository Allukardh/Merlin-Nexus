package cycle

import(
 "testing"
 "context"
 "errors"
 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only facade shares the existing command simulator with external
// cycle_test, which may import orchestrator without a production cycle.
type WorkerFixture struct{
 t *testing.T
 f recoveryFixture
 files *changingFiles
 Gate IntentGate
 Profile config.AdaptiveProfile
 Controller control.Controller
}
func NewWorkerFixture(t *testing.T,activation bool)*WorkerFixture{
 t.Helper()
 if activation{
  f,files,g,p,_:=activationFixture(t)
  return &WorkerFixture{t,f,files,g,p,f.ctl}
 }
 f,files,g,p:=intentExecutionFixture(t)
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
func(f *WorkerFixture)Boot()(string,error){return integrationBoot,nil}
func(f *WorkerFixture)Now()int64{return f.f.k.now}
func(f *WorkerFixture)Advance(now int64){f.f.k.now=now}
func(f *WorkerFixture)Sample()health.Sample{return intentSample(f.t,f.f,f.Profile,f.Now())}
func(f *WorkerFixture)Writes()int{return f.f.k.writes}
func(f *WorkerFixture)FailIPv6(){f.f.k.fail6=true}
func(f *WorkerFixture)Rebuild(){rebuildFixture(f.f)}
func(f *WorkerFixture)AddSecond(){f.files.raw+=secondHost;f.f.k.nativeBase["192.0.2.11"]="wgc2"}
func(f *WorkerFixture)ChangeFirstBase(){f.files.raw="<1>Online>192.0.2.10>>WGC2";f.f.k.nativeBase["192.0.2.10"]="wgc2"}
func(f *WorkerFixture)State()runtime.Record{
 f.t.Helper();s,e:=f.f.store.Load(integrationBoot);if e!=nil||s==nil{f.t.Fatal("committed state",e)}
 return *s
}
func(f *WorkerFixture)Journal()*control.Record{
 f.t.Helper();j,e:=f.Controller.Journal.Load();if e!=nil{f.t.Fatal(e)};return j
}
func(f *WorkerFixture)Guarded()bool{return f.f.k.guarded()}

func NewCleanWorkerFixture(t *testing.T)*WorkerFixture{
 f,files,g,p:=cleanBootstrapFixture(t)
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
func NewRetirementWorkerFixture(t *testing.T)*WorkerFixture{
 f,files,g,p,_:=retireFixture(t)
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
func(f *WorkerFixture)SelectBoth(){f.files.raw=firstHost+secondHost;f.f.k.nativeBase["192.0.2.10"]="wgc1";f.f.k.nativeBase["192.0.2.11"]="wgc2"}
func(f *WorkerFixture)HasState()bool{
 f.t.Helper();s,e:=f.f.store.Load(integrationBoot);if e!=nil{f.t.Fatal(e)};return s!=nil
}

func NewCancellationWorkerFixture(t *testing.T)*WorkerFixture{
 t.Helper()
 f,files,g,p,_,r:=cancelFixture(t,false,1)
 r.Phase="activate_cancel"
 if e:=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}

func(f *WorkerFixture)NativeReturnMismatch(v bool){f.f.k.nativeReturnWrong6=v}
func(f *WorkerFixture)InterruptNextRule6(){f.f.k.crashRule6=true}

func NewExpandedRetirementWorkerFixture(t *testing.T,mode string)*WorkerFixture{
 t.Helper()
 f,files,g,p,_:=expandedExecutionFixture(t,mode)
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
func(f *WorkerFixture)InterruptNextRetirementDelete6(){f.f.k.crashDelete6=true}
func(f *WorkerFixture)FailExpandedNativeReturnAfterCutover(){
 r:=&retirementProofRunner{k:f.f.k}
 r.onRoute=func(args []string)(string,bool){
  if len(f.f.k.rules["-6"])==0&&args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true}
  return "",false
 }
 f.Gate.Runner=r
}
func(f *WorkerFixture)ClearExpandedNativeReturnFailure(){if r,ok:=f.Gate.Runner.(*retirementProofRunner);ok{r.onRoute=nil}}
func(f *WorkerFixture)BeginExpandedRollbackInterrupted(){
 f.t.Helper()
 j:=f.Journal();if j==nil{f.t.Fatal("missing journal")}
 x,e:=control.RecordFingerprint(*j);if e!=nil{f.t.Fatal(e)}
 f.f.k.crashRule6=true
 defer func(){if recover()!="simulated interruption"{f.t.Fatal("expected rollback interruption")}}()
 _,e=f.Gate.RollbackExpandedRetirementObserved(context.Background(),f.Controller,f.Profile,x)
 if e!=nil&&!errors.Is(e,control.ErrRecoveryRequired){f.t.Fatal(e)}
}

// Install a test-only callback at the first actual IPv4 deletion. The
// worker's adapter copies Gate, so install this before constructing it.
func(f *WorkerFixture)OnExpandedRuleDelete(fn func()){
 r:=&expandedRuleInterruptionRunner{k:f.f.k}
 r.onRule=func(op string){if op=="del"{r.onRule=nil;fn()}}
 f.Gate.Runner=r
}

func NewInitialAbortWorkerFixture(t *testing.T,idle bool)*WorkerFixture{
 t.Helper()
 f,files,g,p,_,_:=initialAbortFixture(t,idle,"activate_verify")
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
func(f *WorkerFixture)SelectZero(){
 f.files.raw=expandedZero
 delete(f.f.k.nativeBase,"192.0.2.10");delete(f.f.k.nativeBase,"192.0.2.11")
}
func(f *WorkerFixture)ClearIPv6Failure(){f.f.k.fail6=false}
func(f *WorkerFixture)OnInitialAbortRuleDelete(fn func()){
 r:=&abortMutationRunner{k:f.f.k}
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-6"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;fn()}}
 f.Gate.Runner=r
}

// Test-only pending partial fixture. Neither worker nor adapter may
// choose a recovery path, even when the structural diagnosis is valid.
func NewPartialPendingWorkerFixture(t *testing.T,reverse bool)*WorkerFixture{
 t.Helper()
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,true)
 a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil{t.Fatal(a,e)}
 g.Runner=reverseOriginRunner{f.k,true}
 func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
 g.Runner=f.k
 origin,x:=expandedPending(t,f,"partial_rules")
 if reverse{
  advisory,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);if e!=nil||advisory.Plan==nil{t.Fatal(advisory,e)}
  digest,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
  candidate,e:=control.NewPartialReverseRecord(origin,digest,advisory.Stage);if e!=nil{t.Fatal(e)}
  if e=f.ctl.Journal.Save(candidate);e!=nil{t.Fatal(e)}
 }
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}

func NewPartialEntryWorkerFixture(t *testing.T,overlay bool)*WorkerFixture{
 t.Helper()
 f,files,g,p,_:=partialProofFixture(t,overlay)
 return &WorkerFixture{t,f,files,g,p,f.ctl}
}
