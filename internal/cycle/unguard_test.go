package cycle
import(
 "context"
 "errors"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func TestInterruptedGuardReleasePreservesCommittedSide(t *testing.T){
 ctx:=context.Background()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 f.k.crashBinary="ip6tables"
 crashRun(t,f,q,o,"-D","FORWARD")
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="unguard"{t.Fatalf("%+v %v",j,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 digest,e:=runtime.Digest(*st);if e!=nil||digest!=j.Identity.AfterDigest{t.Fatal("commit digest",e)}
 d:=firewall.Driver{Runner:f.k}
 for i,c:=range j.Firewall.After.Temporary{
  v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||v.Attached!=(i==1){t.Fatalf("guard %d %+v %v",i,v,e)}
 }
 // An unrelated rule is a blocker even if both final guards are intact.
 f.k.rules["-6"][12102]=[]string{"from","all","fwmark","0x20000/0xf0000","lookup","wgc2"}
 n:=f.k.writes
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("foreign rule accepted %v",e)}
 delete(f.k.rules["-6"],12102)
 // A second interruption while resuming is safe to retry.
 f.k.crashChain="FORWARD";f.k.crashOperation="-D";f.k.crashBinary="ip6tables"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected second interruption")}}();_,_=f.gate.Recover(ctx,f.ctl)}()
 out,e:=f.gate.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||out.Side!=control.AfterSide||len(out.Released)!=1||out.Released[0]!="NX6TX"||len(out.Removed)!=2{t.Fatalf("%+v %v",out,e)}
 st,e=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 after,e:=runtime.Digest(*st);if e!=nil||after!=digest{t.Fatal("state changed",e)}
 for _,c:=range st.Kernel.Chains{v,e:=d.Inspect(ctx,c);if e!=nil||!v.Complete||!v.First{t.Fatalf("%+v %v",v,e)}}
}
func TestMissingGuardAfterExternalRebuildRefusesRelease(t *testing.T){
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 f.k.crashBinary="ip6tables"
 crashRun(t,f,q,o,"-D","FORWARD")
 tab:=f.k.tables["iptables/filter"]
 delete(tab.chains,"NX4TX")
 n:=f.k.writes
 if _,e:=f.gate.Recover(context.Background(),f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing guard accepted %v",e)}
}

func TestPersistedStateBeforeUnguardJournalCanResume(t *testing.T){
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 f.k.crashBinary="iptables"
 crashRun(t,f,q,o,"-D","FORWARD")
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="unguard"{t.Fatalf("%+v %v",j,e)}
 // Reproduce the earlier write-ahead phase: the committed file has
 // already been renamed, but the unguard phase has not been recorded.
 j.Phase="persist"
 if e=f.ctl.Journal.Save(*j);e!=nil{t.Fatal(e)}
 out,e:=f.gate.Recover(context.Background(),f.ctl)
 if e!=nil||!out.Cleared||out.Side!=control.AfterSide||len(out.Released)!=2{t.Fatalf("%+v %v",out,e)}
}
