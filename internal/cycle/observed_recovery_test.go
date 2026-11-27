package cycle

import(
 "context"
 "encoding/json"
 "errors"
 "os"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

// Exercise the actual specialist entries, not merely the observation
// helper: valid same-phase replacement, absent record, missing digest,
// busy control lock, then recovery with newly observed exact evidence.
func exerciseObservedRecovery(t *testing.T,f recoveryFixture,run func(string)error){
 t.Helper()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal("pending journal",e)}
 digest,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 old,e:=os.ReadFile(f.ctl.Journal.Path);if e!=nil{t.Fatal(e)}
 prior,e:=f.store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
 n:=f.k.writes
 refuse:=func(label,d string){
  t.Helper()
  if e:=run(d);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("%s: expected no-write refusal, got %v",label,e)}
  saved,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(prior,saved){t.Fatal("committed state changed on refusal",e)}
 }
 refuse("empty fingerprint","")
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 if e=run(digest);!errors.Is(e,runlock.ErrBusy)||f.k.writes!=n{t.Fatal("busy lock accepted",e)}
 if e=lock.Release();e!=nil{t.Fatal(e)}
 j.UpdatedUnix++
 raw,e:=json.Marshal(j);if e!=nil{t.Fatal(e)}
 if e=os.WriteFile(f.ctl.Journal.Path,raw,0600);e!=nil{t.Fatal(e)}
 refuse("same phase replacement",digest)
 got,e:=os.ReadFile(f.ctl.Journal.Path);if e!=nil||!reflect.DeepEqual(raw,got){t.Fatal("replacement changed on refusal",e)}
 if e=os.Remove(f.ctl.Journal.Path);e!=nil{t.Fatal(e)}
 refuse("disappeared",digest)
 if _,e=os.Stat(f.ctl.Journal.Path);!errors.Is(e,os.ErrNotExist){t.Fatal("journal fabricated",e)}
 if e=os.WriteFile(f.ctl.Journal.Path,old,0600);e!=nil{t.Fatal(e)}
 if e=run(digest);e!=nil{t.Fatal("exact observed recovery refused",e)}
 if j,e=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("journal not finalized",j,e)}
}

func TestObservedForwardRecovery(t *testing.T){
 ctx:=context.Background();f,_,g,p,_:=forwardFixture(t)
 s:=intentSample(t,f,p,1300);f.k.fail6=true
 if _,e:=g.ExecuteForward(ctx,f.ctl,p,s,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 _,want,e:=DecodeForward(*j);if e!=nil{t.Fatal(e)}
 s=intentSample(t,f,p,1310)
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=g.ResumeForwardObserved(ctx,f.ctl,p,s,d);if e==nil&&(!v.Complete||!v.Committed){t.Fatal("incomplete forward",v)};return e
 })
 assertForwardCommit(t,f,want)
}

func TestObservedRetirementRecovery(t *testing.T){
 ctx:=context.Background();f,files,g,p,_:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(e)}
 _,want,e:=DecodeRetirement(*j);if e!=nil{t.Fatal(e)}
 f.k.nativeReturnWrong6=false;f.k.now=1610
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=g.ResumeRetirementObserved(ctx,f.ctl,p,d);if e==nil&&(!v.Complete||!v.Committed){t.Fatal("incomplete retirement",v)};return e
 })
 assertRetired(t,f,files,want)
}

func TestObservedRetirementRollback(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=retireFixture(t)
 f.k.nativeReturnWrong6=true
 if _,e:=g.Retire(ctx,f.ctl,p,false);!errors.Is(e,control.ErrRecoveryRequired){t.Fatal(e)}
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.RollbackRetirement(ctx,f.ctl,p)}()
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=g.RollbackRetirementObserved(ctx,f.ctl,p,d);if e==nil&&(!v.Complete||!v.Restored){t.Fatal("incomplete rollback",v)};return e
 })
 assertRepairExact(t,f,prior)
}

func TestObservedRepairRecovery(t *testing.T){
 ctx:=context.Background();f,g,prior:=repairFixture(t);rebuildFixture(f)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=g.ResumeObserved(ctx,f.ctl,d);if e==nil&&!v.Complete{t.Fatal("incomplete repair",v)};return e
 })
 assertRepairExact(t,f,prior)
}

func TestObservedIntentRecovery(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw+=secondHost;f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1300);f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Execute(ctx,f.ctl,p,s)}()
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=g.RecoverObserved(ctx,f.ctl,d);if e==nil&&(!v.Cleared||!v.RolledBack){t.Fatal("incomplete intent rollback",v)};return e
 })
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(prior,st){t.Fatal("prior changed",e)}
}

func TestObservedOrdinaryRecovery(t *testing.T){
 ctx:=context.Background();f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 crashRun(t,f,q,o,"-N","NX6FA")
 exerciseObservedRecovery(t,f,func(d string)error{
  v,e:=f.gate.RecoverObserved(ctx,f.ctl,d);if e==nil&&(!v.Cleared||v.Side!=control.BeforeSide){t.Fatal("incomplete detached recovery",v)};return e
 })
 if st,e:=f.store.Load(integrationBoot);e!=nil||st!=nil{t.Fatal("state fabricated",e)}
 if len(f.k.rules["-4"])+len(f.k.rules["-6"])!=0{t.Fatal("rule changed")}
}
