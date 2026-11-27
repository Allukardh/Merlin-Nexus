package cycle

import(
 "context"
 "errors"
 "os"
 "path/filepath"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/recovery"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
type recoveryFixture struct{
 k *fullKernel
 ctl control.Controller
 store runtime.Store
 gate recovery.Gate
}
func newRecoveryFixture(t *testing.T)recoveryFixture{
 t.Helper()
 k:=newFull(t)
 root:=filepath.Join(t.TempDir(),"runtime");if e:=os.Mkdir(root,0700);e!=nil{t.Fatal(e)}
 c:=control.Controller{LockPath:filepath.Join(root,"lock"),Journal:control.Store{Path:filepath.Join(root,"journal")}}
 store:=runtime.Store{Path:filepath.Join(root,"committed")}
 return recoveryFixture{k,c,store,recovery.Gate{Runner:k,Files:integrationFiles{},Store:store,Hooks:"/jffs/scripts",Clock:func()time.Time{return time.Unix(k.now,0)}}}
}
func(f recoveryFixture)bootstrap(t *testing.T)(Prepared,*observer.Observer){
 t.Helper()
 ctx:=context.Background();k:=f.k;k.now=1000
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 old:=discovery.Read(ctx,k,f.gate.Files,980)
 m,e:=health.Measure(ctx,k,p,old,func()time.Time{return time.Unix(990,0)});if e!=nil{t.Fatal(e)}
 cur:=discovery.Read(ctx,k,f.gate.Files,1000)
 audit:=preflight.Audit(ctx,k,cur,kernelrules.Ledger{},nil);if !audit.Ready{t.Fatal(audit.Issues)}
 s:=health.Sample{Snapshot:old,Result:m}
 q,e:=Prepare(p,integrationBoot,nil,s,cur,audit.LAN,1000);if e!=nil||q.Action!="bootstrap"{t.Fatalf("%+v %v",q,e)}
 o:=&observer.Observer{Runner:k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:"1.1.1.1",Target6:"2606:4700:4700::1111"}
 return q,o
}
func crashRun(t *testing.T,f recoveryFixture,q Prepared,o *observer.Observer,op,chain string){
 t.Helper()
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 f.k.crashOperation,f.k.crashChain=op,chain
 defer func(){if v:=recover();v!="simulated interruption"{t.Fatalf("expected interruption, got %v",v)}}()
 _,e=kernelbackend.Run(context.Background(),f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)
 t.Logf("unexpected return: %v",e)
}
func TestInterruptedPreparationRecoversConfirmedDetachedOnly(t *testing.T){
 ctx:=context.Background()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 crashRun(t,f,q,o,"-N","NX6FA")
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="prepare"||j.Identity==nil||!j.Identity.BeforeAbsent||len(j.Stages)!=2||j.Stages[0].Status!="created_complete"||j.Stages[1].Status!="started"{t.Fatalf("%+v %v",j,e)}
 if _,ok:=f.k.tables["iptables/filter"].chains["NX4FA"];!ok{t.Fatal("confirmed chain missing")}
 // A matching object in the uncertain slot is NOT proof of creation.
 f.k.tables["ip6tables/filter"].chains["NX6FA"]=nil
 n:=f.k.writes
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("unconfirmed chain accepted: %v",e)}
 delete(f.k.tables["ip6tables/filter"].chains,"NX6FA")
 out,e:=f.gate.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||out.Side!=control.BeforeSide||len(out.Removed)!=1||out.Removed[0]!="NX4FA"{t.Fatalf("%+v %v",out,e)}
 if j,e=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("%+v %v",j,e)}
 if len(f.k.rules["-4"])+len(f.k.rules["-6"])!=0{t.Fatal("route writes during detached recovery")}
}
func TestInterruptedCleanupPreservesCommittedPolicy(t *testing.T){
 ctx:=context.Background()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 crashRun(t,f,q,o,"-X","NX4TX")
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="cleanup"||j.Identity==nil{t.Fatalf("%+v %v",j,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 before,e:=runtime.Digest(*st);if e!=nil||before!=j.Identity.AfterDigest{t.Fatal("commit digest mismatch",e)}
 out,e:=f.gate.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||out.Side!=control.AfterSide||len(out.Removed)!=2{t.Fatalf("%+v %v",out,e)}
 st,e=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 after,e:=runtime.Digest(*st);if e!=nil||after!=before{t.Fatal("recovery altered state",e)}
 for _,c:=range st.Kernel.Chains{
  v,e:=(firewall.Driver{Runner:f.k}).Inspect(ctx,c)
  if e!=nil||!v.Complete||!v.First||!v.Attached{t.Fatalf("active chain changed: %+v %v",v,e)}
 }
 raw4,_:=f.k.Run(ctx,"ip","-4","rule","show");raw6,_:=f.k.Run(ctx,"ip","-6","rule","show")
 if e=st.Kernel.Ledger.Verify(raw4,raw6);e!=nil{t.Fatal(e)}
}
func TestInterruptedGuardPhaseRefusesDetachedRecovery(t *testing.T){
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 crashRun(t,f,q,o,"-I","FORWARD")
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="guard"{t.Fatalf("%+v %v",j,e)}
 n:=f.k.writes
 if _,e=f.gate.Recover(context.Background(),f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("unsafe recovery: %v",e)}
}
