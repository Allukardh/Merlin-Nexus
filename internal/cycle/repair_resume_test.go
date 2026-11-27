package cycle
import(
 "context"
 "errors"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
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

func assertRepairExact(t *testing.T,f recoveryFixture,st runtime.Record){
 t.Helper()
 if d:=drift.Read(context.Background(),f.k,st.Kernel.Ledger,st.Kernel.Chains);d.Classification!="intact"{t.Fatalf("%+v",d)}
 got,e:=f.store.Load(integrationBoot);if e!=nil||got==nil{t.Fatal(e)}
 a,_:=runtime.Digest(st);b,_:=runtime.Digest(*got);if a!=b{t.Fatal("committed state changed")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("journal %+v %v",j,e)}
}
func TestRepairEarlyPreparationResumesOnlyConfirmed(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t);rebuildFixture(f)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-N";f.k.crashChain="NX6FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected stage interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="repair_prepare"||j.Repair==nil||len(j.Stages)!=2||j.Stages[0].Status!="created_complete"||j.Stages[1].Status!="started"{t.Fatalf("%+v %v",j,e)}
 d:=firewall.Driver{Runner:f.k};v:=j.Firewall.After.Final[1]
 if e=d.Stage(ctx,v);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("unconfirmed stage accepted %v",e)}
 if e=d.RemoveDetached(ctx,v);e!=nil{t.Fatal(e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-N";f.k.crashChain="NX6FA"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected repeated interruption")}}();_,_=g.Resume(ctx,f.ctl)}()
 out,e:=g.Resume(ctx,f.ctl);if e!=nil||!out.Complete||len(out.CreatedChains)!=4||out.AddedRules!=1{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,st)
}
func TestRepairEarlyGuardResumesMixedInitialAttachments(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t)
 d:=firewall.Driver{Runner:f.k}
 if e:=d.Detach(ctx,st.Kernel.Chains[0]);e!=nil{t.Fatal(e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected guard interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="repair_guard"||j.Repair==nil||len(j.Repair.InitialAttached)!=2||len(j.Repair.Guards)!=2||j.Repair.Guards[0].Status!="attached"||j.Repair.Guards[1].Status!="started"{t.Fatalf("%+v %v",j,e)}
 // A native event that detaches a previously attached final must block.
 if e=d.Detach(ctx,st.Kernel.Chains[2]);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("lost initial jump accepted %v",e)}
 if e=d.AttachFirst(ctx,st.Kernel.Chains[2]);e!=nil{t.Fatal(e)}
 // A successful second jump before its receipt may be recognized.
 if e=d.AttachFirst(ctx,j.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 out,e:=g.Resume(ctx,f.ctl);if e!=nil||!out.Complete||out.AddedRules!=0||len(out.CreatedChains)!=0{t.Fatalf("%+v %v",out,e)}
 assertRepairExact(t,f,st)
}
func TestRepairEarlyGuardLostAndLegacyRefuse(t *testing.T){
 ctx:=context.Background();f,g,_:=repairFixture(t);rebuildFixture(f)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected guard interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Repair==nil{t.Fatal(e)}
 old:=*j;old.Repair=nil
 if e=f.ctl.Journal.Save(old);e!=nil{t.Fatal(e)}
 n:=f.k.writes
 if _,e=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("legacy early repair accepted %v",e)}
 if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 if e=(firewall.Driver{Runner:f.k}).Detach(ctx,j.Firewall.After.Temporary[0]);e!=nil{t.Fatal(e)}
 n=f.k.writes
 if _,e=g.Resume(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing confirmed guard accepted %v",e)}
}

func TestRepairDoctorReportsInitialJumpsAndGuards(t *testing.T){
 ctx:=context.Background();f,g,st:=repairFixture(t)
 if e:=(firewall.Driver{Runner:f.k}).Detach(ctx,st.Kernel.Chains[0]);e!=nil{t.Fatal(e)}
 f.k.crashBinary="ip6tables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=g.Repair(ctx,f.ctl)}()
 n:=f.k.writes
 rep:=doctor.Read(ctx,f.k,f.gate.Files,doctor.Paths{State:f.store.Path,Journal:f.ctl.Journal.Path,Hooks:f.gate.Hooks},1300)
 if rep.ApplyEnabled||rep.ChecksPassed||rep.Journal!="repair_guard"||len(rep.RepairInitialAttached)!=2||len(rep.JournalGuards)!=2||rep.JournalGuards[0].Recorded!="attached"||rep.JournalGuards[1].Recorded!="started"||rep.JournalGuards[1].Assessment!="exact_detached"||f.k.writes!=n{t.Fatalf("diagnostic %+v",rep)}
}
