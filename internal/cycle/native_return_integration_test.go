package cycle

import (
 "context"
 "errors"
 "fmt"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func removalFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p:=overlayIntentFixture(t)
 // Retain the first host's adaptive WGC2 overlay while adding another
 // host on WGC2, so the IPv6 policy rule is shared by both identities.
 files.raw=firstHost+secondHost
 f.k.nativeBase["192.0.2.10"]="wgc1"
 f.k.nativeBase["192.0.2.11"]="wgc2"
 s:=intentSample(t,f,p,1600)
 v,e:=g.Execute(context.Background(),f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("addition %+v %v",v,e)}
 prior,e:=f.store.Load(integrationBoot)
 if e!=nil||prior==nil||len(prior.Kernel.Assignments)!=2||len(prior.Kernel.Ledger.IPv6)!=1||prior.Projection.IPv4Overrides["192.0.2.10"]!="wgc2"{t.Fatalf("prior %+v %v",prior,e)}
 files.raw=secondHost
 delete(f.k.nativeBase,"192.0.2.10")
 return f,files,g,p,*prior
}
func assertNativeRemoval(t *testing.T,f recoveryFixture,prior runtime.Record){
 t.Helper()
 st,e:=f.store.Load(integrationBoot)
 if e!=nil||st==nil||len(st.Kernel.Assignments)!=1||st.Kernel.Assignments[0]!=prior.Kernel.Assignments[1]||len(st.Kernel.Ledger.IPv4)!=0||!reflect.DeepEqual(st.Kernel.Ledger.IPv6,prior.Kernel.Ledger.IPv6)||!reflect.DeepEqual(st.Decisions["192.0.2.11"],prior.Decisions["192.0.2.11"]){t.Fatalf("removed policy %+v %v",st,e)}
 if _,ok:=st.Decisions["192.0.2.10"];ok{t.Fatal("removed history retained")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("journal %+v %v",j,e)}
}
func TestNativeRemovalVerifiesBothFamiliesAndRollsBack(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 // Stale native selector must stop before any mutation.
 f.k.nativeBase["192.0.2.10"]="wgc1";n:=f.k.writes
 if _,e:=runHistoricalRemoval(ctx,g,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("stale native selector accepted %v",e)}
 delete(f.k.nativeBase,"192.0.2.10")
 s=intentSample(t,f,p,1910);f.k.nativeReturnWrong6=true
 v,e:=runHistoricalRemoval(ctx,g,f.ctl,p,s)
 if e==nil||!v.RolledBack||v.RecoveryRequired{t.Fatalf("native IPv6 mismatch %+v %v",v,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior){t.Fatalf("rollback %+v %v",st,e)}
 if files.raw!=secondHost||f.k.nativeBase["192.0.2.10"]!=""{t.Fatal("native edit reverted")}
 f.k.nativeReturnWrong6=false;s=intentSample(t,f,p,1920)
 v,e=runHistoricalRemoval(ctx,g,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 assertNativeRemoval(t,f,prior)
}
func TestNativeRemovalInterruptedRollback(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 slot:="A";if prior.Kernel.Slot=="A"{slot="B"}
 f.k.crashBinary="iptables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX4F"+slot
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=runHistoricalRemoval(ctx,g,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv4"{t.Fatalf("%+v %v",j,e)}
 saved:=f.k.rules["-6"][12102];delete(f.k.rules["-6"],12102);n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("missing shared rule accepted %v",e)}
 f.k.rules["-6"][12102]=saved
 out,e:=g.Recover(ctx,f.ctl)
 if e!=nil||!out.Cleared||!out.RolledBack||out.Side!=control.BeforeSide{t.Fatalf("%+v %v",out,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil||!reflect.DeepEqual(*st,prior)||files.raw!=secondHost{t.Fatalf("rollback %+v %v",st,e)}
 s=intentSample(t,f,p,1910)
 v,e:=runHistoricalRemoval(ctx,g,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatalf("retry %+v %v",v,e)}
 assertNativeRemoval(t,f,prior)
}
func TestNativeRemovalCommittedReleaseRequiresNativePostcondition(t *testing.T){
 ctx:=context.Background();f,_,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 f.k.crashBinary="ip6tables";f.k.crashOperation="-D";f.k.crashChain="FORWARD";f.k.crashJump="NX6TX"
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected interruption")}}();_,_=runHistoricalRemoval(ctx,g,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="unguard"{t.Fatalf("%+v %v",j,e)}
 f.k.nativeReturnWrong6=true;n:=f.k.writes
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("bad native route accepted %v",e)}
 f.k.nativeReturnWrong6=false
 out,e:=g.Recover(ctx,f.ctl);if e!=nil||!out.Cleared||out.Side!=control.AfterSide||len(out.Released)!=1{t.Fatalf("%+v %v",out,e)}
 assertNativeRemoval(t,f,prior)
}
func TestLastNativeRemovalStillGated(t *testing.T){
 ctx:=context.Background();f,files,g,p:=overlayIntentFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10")
 s:=intentSample(t,f,p,1600);n:=f.k.writes
 if _,e:=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("last host removal accepted %v",e)}
}

// Test-only historical writer reproduces the old guarded protocol to
// create genuine interrupted journals for backwards recovery tests.
// No production flag or exported compatibility writer is introduced.
type historicalRemovalObserver struct{*intentObserver}
func(t historicalRemovalObserver)ValidateIntentTransition(v routing.Transition)error{
 o:=t.intentObserver
 if o.plan.After==nil||o.plan.Action!="reconcile_policy"||!reflect.DeepEqual(v,o.transition())||v.PreviousIntentFingerprint==v.IntentFingerprint||v.PreviousIntentFingerprint==""||o.plan.Before.Kernel.Slot==""||o.plan.ProfileChanged||len(o.plan.After.Kernel.Assignments)==0||len(o.plan.Changes)==0{return fmt.Errorf("invalid historical removal fixture")}
 for _,c:=range o.plan.Changes{
  if c.Kind!="removed_to_native"||!priorOverlay(c.OldDestination,o.plan.Before.Projection.IPv4Overrides[c.IP]){return fmt.Errorf("historical removal fixture requires restorable removal")}
 }
 return nil
}
func(t historicalRemovalObserver)Preflight(ctx context.Context,v routing.Transition)error{
 if e:=t.ValidateIntentTransition(v);e!=nil{return e}
 return t.preflight(ctx)
}
func(t historicalRemovalObserver)RecoveryIdentity(ctx context.Context)(*control.RecoveryIdentity,error){
 if e:=t.ValidateIntentTransition(t.transition());e!=nil{return nil,e}
 return t.recoveryIdentity(ctx)
}
func runHistoricalRemoval(ctx context.Context,g IntentGate,c control.Controller,p config.AdaptiveProfile,sample health.Sample)(out routing.TransactionResult,err error){
 boot,e:=runtime.BootID(g.Files);if e!=nil{return out,e}
 prior,e:=g.Store.Load(boot);if e!=nil{return out,e};if prior==nil{return out,fmt.Errorf("historical fixture requires prior")}
 now:=g.Clock().Unix();s:=discovery.Read(ctx,g.Runner,g.Files,now)
 plan,e:=PrepareIntent(p,boot,*prior,sample,s,prior.LAN,now);if e!=nil{return out,e}
 o:=historicalRemovalObserver{&intentObserver{g:g,p:p,sample:sample,plan:plan}}
 if e=o.ValidateIntentTransition(o.transition());e!=nil{return out,e}
 return kernelbackend.Run(ctx,c,g.Runner,firewall.Driver{Runner:g.Runner},o,kernelbackend.Request{Transition:o.transition(),Prior:prior.Kernel,OldProjection:prior.Projection,NewProjection:plan.After.Projection,LAN:prior.LAN})
}

func TestHistoricalRemovalRecoveryThenDedicatedRetry(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=removalFixture(t)
 s:=intentSample(t,f,p,1900)
 slot:="A";if prior.Kernel.Slot=="A"{slot="B"}
 f.k.crashBinary="iptables";f.k.crashOperation="-I";f.k.crashChain="FORWARD";f.k.crashJump="NX4F"+slot
 func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected historical interruption")}}();_,_=runHistoricalRemoval(ctx,g,f.ctl,p,s)}()
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil||j.Phase!="ipv4"||j.PartialRemoval!=nil{t.Fatal(j,e)}
 x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Proposal.Action!="recover_intent"||life.PendingDigest!=x{t.Fatal(life,e)}
 n:=f.k.writes
 if v,e:=g.InspectPartialEntry(ctx,f.ctl,p,life);e==nil||v.EvidenceComplete||f.k.writes!=n{t.Fatal(v,e)}
 if out,e:=g.Execute(ctx,f.ctl,p,s);e==nil||out.Committed||f.k.writes!=n{t.Fatal(out,e)}
 if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,j){t.Fatal(saved,e)}
 recovered,e:=g.RecoverObserved(ctx,f.ctl,x)
 if e!=nil||!recovered.Cleared||!recovered.RolledBack||recovered.Side!=control.BeforeSide{t.Fatal(recovered,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 f.k.now=1910;raw:=files.raw
 life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Proposal.Action!="plan_partial_removal"||life.Proposal.NeedsSample{t.Fatal(life,e)}
 n=f.k.writes
 if out,e:=g.Execute(ctx,f.ctl,p,s);e==nil||out.Committed||f.k.writes!=n{t.Fatal(out,e)}
 selected,e:=g.InspectPartialEntry(ctx,f.ctl,p,life);if e!=nil||!selected.EvidenceComplete{t.Fatal(selected,e)}
 out,e:=g.ExecutePartialEntryObserved(ctx,f.ctl,p,selected,ExecutePartialForwardStart)
 if e!=nil||!out.Complete||!out.Committed||files.raw!=raw{t.Fatal(out,e)}
 assertPartialDone(t,f,*selected.Removal.Plan)
}
