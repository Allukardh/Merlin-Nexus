package cycle

import (
 "context"
 "errors"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func interruptedSwitch(t *testing.T)(recoveryFixture,runtime.Record){
 t.Helper()
 ctx:=context.Background()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 result,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)
 if e!=nil||!result.Committed{t.Fatalf("bootstrap %+v %v",result,e)}
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatalf("prior %+v %v",prior,e)}
 f.k.lost,f.k.offline=true,true;f.k.now=1300
 old:=discovery.Read(ctx,f.k,f.gate.Files,1280)
 m,e:=health.Measure(ctx,f.k,o.Profile,old,func()time.Time{return time.Unix(1290,0)});if e!=nil{t.Fatal(e)}
 cur:=discovery.Read(ctx,f.k,f.gate.Files,1300)
 audit:=preflight.Audit(ctx,f.k,cur,prior.Kernel.Ledger,prior.Kernel.Chains);if !audit.Ready{t.Fatal(audit.Issues)}
 s:=health.Sample{Snapshot:old,Result:m}
 q,e=Prepare(o.Profile,integrationBoot,prior,s,cur,audit.LAN,1300)
 if e!=nil||q.Action!="switch"{t.Fatalf("switch %+v %v",q,e)}
 o=&observer.Observer{Runner:f.k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock,Before:q.Before,After:*q.After,Sample:s,Profile:o.Profile,Target4:o.Target4,Target6:o.Target6}
 req,e=q.Request();if e!=nil{t.Fatal(e)}
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected IPv6 interruption")}}();_,_=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv6"{t.Fatalf("journal %+v %v",j,e)}
 if !f.k.guarded()||len(f.k.rules["-4"])!=1{t.Fatal("expected mixed guarded policy")}
 return f,*prior
}
func TestInterruptedMixedPolicyRollsBackAndResumesRelease(t *testing.T){
 ctx:=context.Background()
 f,prior:=interruptedSwitch(t)
 // Foreign exact-looking reserved rule must prevent any mutation.
 f.k.rules["-6"][12103]=[]string{"from","all","fwmark","0x30000/0xf0000","lookup","wgc3"}
 n:=f.k.writes
 if _,e:=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("foreign accepted %v",e)}
 delete(f.k.rules["-6"],12103)
 // Crash during rollback after rules are restored and before old slot reattach.
 f.k.crashBinary="iptables";f.k.crashChain="FORWARD";f.k.crashOperation="-I"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected second interruption")}}();_,_=f.gate.Recover(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="rollback_recovery"{t.Fatalf("%+v %v",j,e)}
 out,e:=f.gate.Recover(ctx,f.ctl);if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 a,e:=runtime.Digest(prior);if e!=nil{t.Fatal(e)}
 b,e:=runtime.Digest(*st);if e!=nil||a!=b{t.Fatal("prior metadata changed",e)}
 r4,_:=f.k.Run(ctx,"ip","-4","rule","show");r6,_:=f.k.Run(ctx,"ip","-6","rule","show")
 if e=prior.Kernel.Ledger.Verify(r4,r6);e!=nil{t.Fatal(e)}
 d:=firewall.Driver{Runner:f.k}
 for _,c:=range prior.Kernel.Chains{v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||!v.First{t.Fatalf("%+v %v",v,e)}}
 if j,e=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("%+v %v",j,e)}
}
func TestGuardedRollbackRefusesLostGuard(t *testing.T){
 f,_:=interruptedSwitch(t)
 ctx:=context.Background();j,e:=f.ctl.Journal.Load();if e!=nil{t.Fatal(e)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("lost guard accepted %v",e)}
}
