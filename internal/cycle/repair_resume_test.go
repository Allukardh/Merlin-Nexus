package cycle
import(
 "context"
 "errors"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func TestRepairReleaseAndCleanupResume(t *testing.T){
 for _,op:=range []string{"-D","-X"}{
  t.Run(op,func(t *testing.T){
   ctx:=context.Background();f,g,st:=repairFixture(t);rebuildFixture(f)
   f.k.crashBinary="ip6tables";f.k.crashOperation=op
   if op=="-D"{f.k.crashChain="FORWARD"}else{f.k.crashChain="NX6TX"}
   func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected repair interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
   j,e:=f.ctl.Journal.Load();want:="repair_release";if op=="-X"{want="repair_cleanup"}
   if e!=nil||j==nil||j.Phase!=want{t.Fatalf("%+v %v",j,e)}
   // Introduce a foreign reserved rule; no release/cleanup is allowed.
   f.k.rules["-6"][12102]=[]string{"from","all","fwmark","0x20000/0xf0000","lookup","wgc2"}
   n:=f.k.writes
   if _,e=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("accepted foreign rule %v",e)}
   delete(f.k.rules["-6"],12102)
   out,e:=g.Resume(ctx,f.ctl);if e!=nil||!out.Complete||out.AddedRules!=0{t.Fatalf("%+v %v",out,e)}
   if d:=drift.Read(ctx,f.k,st.Kernel.Ledger,st.Kernel.Chains);d.Classification!="intact"{t.Fatalf("%+v",d)}
   got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil{t.Fatalf("%+v %v",got,e)}
   a,_:=runtime.Digest(st);b,_:=runtime.Digest(*got);if a!=b{t.Fatal("committed state changed")}
   if j,e=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("%+v %v",j,e)}
  })
 }
}

func TestRepairRulesResumeAfterRepeatedInterruption(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t);rebuildFixture(f)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected rule interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected repeated rule interruption")}}();_,_=g.Resume(ctx,f.ctl)}()
 out,e:=g.Resume(ctx,f.ctl)
 if e!=nil||!out.Complete||out.AddedRules!=1{t.Fatalf("%+v %v",out,e)}
 if d:=drift.Read(ctx,f.k,st.Kernel.Ledger,st.Kernel.Chains);d.Classification!="intact"{t.Fatalf("%+v",d)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil{t.Fatalf("%+v %v",got,e)}
 a,_:=runtime.Digest(st);b,_:=runtime.Digest(*got);if a!=b{t.Fatal("committed state changed")}
}
func TestGuardedRepairRefusesLostGuard(t *testing.T){
 ctx:=context.Background();f,g,_:=repairFixture(t);rebuildFixture(f)
 f.k.crashRule6=true
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 tab:=f.k.tables["ip6tables/filter"]
 tab.chains[tab.parent]=[][]string{{"-j","NATIVE"}}
 n:=f.k.writes
 if _,e:=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("lost guard accepted %v",e)}
}

func TestRepairAttachResumeDoesNotRegressPhase(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t);rebuildFixture(f)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="PREROUTING"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected mark attach interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="repair_attach"{t.Fatalf("%+v %v",j,e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="PREROUTING"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected repeated attach interruption")}}();_,_=g.Resume(ctx,f.ctl)}()
 j,e=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="repair_attach"{t.Fatalf("phase regressed %+v %v",j,e)}
 out,e:=g.Resume(ctx,f.ctl);if e!=nil||!out.Complete||out.AddedRules!=0{t.Fatalf("%+v %v",out,e)}
 if d:=drift.Read(ctx,f.k,st.Kernel.Ledger,st.Kernel.Chains);d.Classification!="intact"{t.Fatal(d)}
}
