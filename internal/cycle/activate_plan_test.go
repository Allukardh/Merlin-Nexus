package cycle

import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
func activationFixture(t *testing.T)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,runtime.Record){
 t.Helper()
 f,files,g,p,_:=retireFixture(t)
 out,e:=g.Retire(context.Background(),f.ctl,p,false);if e!=nil||!out.Complete{t.Fatalf("retire %+v %v",out,e)}
 idle,e:=f.store.Load(integrationBoot);if e!=nil||idle==nil||!idle.Idle{t.Fatal("idle",e)}
 files.raw=firstHost+secondHost
 f.k.nativeBase["192.0.2.10"]="wgc1";f.k.nativeBase["192.0.2.11"]="wgc2"
 return f,files,g,p,*idle
}
func TestActivationProposalAfterRetirement(t *testing.T){
 ctx:=context.Background();f,_,g,p,idle:=activationFixture(t)
 s:=intentSample(t,f,p,1900);n:=f.k.writes
 r,e:=g.InspectActivation(ctx,p,s);if e!=nil{t.Fatal(e)}
 a,b,e:=DecodeActivation(r)
 if e!=nil||!reflect.DeepEqual(a,idle)||b.Idle||b.Kernel.Slot!="A"||len(b.Kernel.Assignments)!=2||b.Kernel.Assignments[0].Destination!="wgc1"||b.Kernel.Assignments[1].Destination!="wgc2"||len(b.Kernel.Ledger.IPv4)!=0||len(b.Kernel.Ledger.IPv6)!=2||b.Decisions["192.0.2.10"].LastSwitchUnix!=0||len(r.Firewall.After.AffectedMACs)!=2{t.Fatalf("activation %+v %v",b,e)}
 if f.k.writes!=n{t.Fatal("inspection wrote kernel")}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,&idle){t.Fatal("idle changed",e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j!=nil{t.Fatal("inspection wrote journal",e)}
 if e=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(e)}
 x,y,e:=DecodeActivation(*saved);if e!=nil||!reflect.DeepEqual(a,x)||!reflect.DeepEqual(b,y){t.Fatal("round trip",e)}
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("intent recovery accepted",e)}
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatal("generic recovery accepted",e)}
 bad:=*saved;bad.Phase="activate_rules";if bad.Validate()==nil{t.Fatal("unconfirmed guard/stages accepted")}
 bad=*saved;bad.Phase="prepare";if bad.Validate()==nil{t.Fatal("activation payload accepted as normal")}
 bad=*saved;fw:=*saved.Firewall;bad.Firewall=&fw;fw.After.AffectedMACs=[]string{"02:00:00:00:00:98","02:00:00:00:00:99"}
 if _,_,e=DecodeActivation(bad);e==nil{t.Fatal("noncanonical guard accepted")}
}
func TestActivationRejectsUnverifiedSelection(t *testing.T){
 ctx:=context.Background();f,files,g,p,idle:=activationFixture(t)
 s:=intentSample(t,f,p,1900);n:=f.k.writes
 delete(f.k.nativeBase,"192.0.2.11")
 if _,e:=g.InspectActivation(ctx,p,s);e==nil||f.k.writes!=n{t.Fatal("missing native rule accepted",e)}
 f.k.nativeBase["192.0.2.11"]="wgc2"
 f.k.offline=true
 s=intentSample(t,f,p,1910)
 if _,e:=g.InspectActivation(ctx,p,s);e==nil||f.k.writes!=n{t.Fatal("offline host accepted",e)}
 f.k.offline=false;s=intentSample(t,f,p,1920)
 if _,e:=g.InspectActivation(ctx,p,s);e!=nil{t.Fatal(e)}
 f.k.tables["iptables/filter"].chains["NX4FA"]=nil
 if _,e:=g.InspectActivation(ctx,p,s);e==nil||f.k.writes!=n{t.Fatal("unknown chain accepted",e)}
 delete(f.k.tables["iptables/filter"].chains,"NX4FA")
 cur:=discovery.Read(ctx,f.k,files,1920)
 if _,e:=Prepare(p,integrationBoot,&idle,s,cur,idle.LAN,1920);e==nil{t.Fatal("ordinary cycle accepted idle")}
 s.Snapshot.ObservedAt=idle.CommittedUnix
 if _,e:=PrepareActivation(p,integrationBoot,idle,s,cur,idle.LAN,1920);e==nil{t.Fatal("pre-idle sample accepted")}
 files.raw=""
 if _,e:=g.InspectActivation(ctx,p,s);e==nil||f.k.writes!=n{t.Fatal("unconfirmed empty accepted",e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,&idle){t.Fatal("idle changed",e)}
}
