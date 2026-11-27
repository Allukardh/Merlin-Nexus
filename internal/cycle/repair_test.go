package cycle

import (
 "context"
 "errors"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/repair"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func repairFixture(t *testing.T)(recoveryFixture,repair.Gate,runtime.Record){
 t.Helper()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 v,e:=kernelbackend.Run(context.Background(),f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)
 if e!=nil||!v.Committed{t.Fatalf("%+v %v",v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 return f,repair.Gate{Runner:f.k,Files:f.gate.Files,Store:f.store,Hooks:f.gate.Hooks,Clock:f.gate.Clock},*st
}
func rebuildFixture(f recoveryFixture){
 for _,tab:=range f.k.tables{
  for n:=range tab.chains{if strings.HasPrefix(n,"NX"){delete(tab.chains,n)}}
  tab.chains[tab.parent]=[][]string{{"-j","NATIVE"}}
 }
 delete(f.k.rules["-6"],12101)
}
func TestRepairNativeRebuildPreservesExactStateAndNoop(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t)
 n:=f.k.writes
 out,e:=g.Repair(ctx,f.ctl)
 if e!=nil||!out.Complete||out.Changed||f.k.writes!=n{t.Fatalf("intact %+v %v",out,e)}
 rebuildFixture(f)
 out,e=g.Repair(ctx,f.ctl)
 if e!=nil||!out.Complete||!out.Changed||out.AddedRules!=1||len(out.CreatedChains)!=5{t.Fatalf("repair %+v %v",out,e)}
 if d:=drift.Read(ctx,f.k,st.Kernel.Ledger,st.Kernel.Chains);d.Classification!="intact"{t.Fatalf("%+v",d)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil{t.Fatalf("%+v %v",got,e)}
 a,e:=runtime.Digest(st);if e!=nil{t.Fatal(e)}
 b,e:=runtime.Digest(*got);if e!=nil||a!=b{t.Fatal("committed state changed",e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("%+v %v",j,e)}
 n=f.k.writes
 if out,e=g.Repair(ctx,f.ctl);e!=nil||!out.Complete||out.Changed||f.k.writes!=n{t.Fatalf("repeat %+v %v",out,e)}
}
func TestRepairDetachedChainDoesNotRecreateExistingFinal(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t)
 d:=firewall.Driver{Runner:f.k}
 if e:=d.Detach(ctx,st.Kernel.Chains[0]);e!=nil{t.Fatal(e)}
 out,e:=g.Repair(ctx,f.ctl)
 if e!=nil||!out.Complete||out.AddedRules!=0||len(out.CreatedChains)!=2{t.Fatalf("%+v %v",out,e)}
 for _,c:=range st.Kernel.Chains{v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||!v.First{t.Fatalf("%+v %v",v,e)}}
}
func TestRepairForeignObjectRefusesBeforeWrites(t *testing.T){
 f,g,_:=repairFixture(t);rebuildFixture(f)
 f.k.rules["-6"][12102]=[]string{"from","all","fwmark","0x20000/0xf0000","lookup","wgc2"}
 n:=f.k.writes
 if _,e:=g.Repair(context.Background(),f.ctl);e==nil||f.k.writes!=n{t.Fatalf("foreign rule accepted %v",e)}
 delete(f.k.rules["-6"],12102)
 f.k.tables["iptables/filter"].chains["NX4FB"]=nil
 if _,e:=g.Repair(context.Background(),f.ctl);e==nil||f.k.writes!=n{t.Fatalf("foreign chain accepted %v",e)}
}
func TestInterruptedRepairBlocksNormalAndRepairWriters(t *testing.T){
 ctx:=context.Background();f,g,_:=repairFixture(t);rebuildFixture(f)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="repair_rules"{t.Fatalf("%+v %v",j,e)}
 if !f.k.guarded(){t.Fatal("temporary guards not retained")}
 n:=f.k.writes
 if _,e=g.Repair(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("repair writer accepted %v",e)}
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("ordinary recovery accepted repair %v",e)}
}
