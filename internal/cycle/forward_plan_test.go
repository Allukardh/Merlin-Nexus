package cycle

import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func TestForwardNativeBaseProposalAndJournal(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw="<1>Online>192.0.2.10>>WGC2"
 f.k.nativeBase["192.0.2.10"]="wgc2"
 s:=intentSample(t,f,p,1300)
 n:=f.k.writes
 // The ordinary rollback-based executor must still refuse.
 if _,e=g.Execute(ctx,f.ctl,p,s);e==nil||f.k.writes!=n{t.Fatalf("ordinary execution accepted %v",e)}
 q,e:=g.InspectForward(ctx,p,s)
 if e!=nil||f.k.writes!=n{t.Fatalf("forward proposal: %v",e)}
 a,b,e:=DecodeForward(q)
 if e!=nil||!reflect.DeepEqual(a,*prior)||b.Kernel.Assignments[0].Destination!="wgc2"||b.Preferred["192.0.2.10"]!="wgc2"||len(b.Kernel.Ledger.IPv4)!=0||b.Decisions["192.0.2.10"].LastSwitchUnix!=1300{t.Fatalf("decoded %+v %v",b,e)}
 if !reflect.DeepEqual(q.Firewall.After.AffectedMACs,[]string{"02:00:00:00:00:10"}){t.Fatal(q.Firewall.After.AffectedMACs)}
 if e=f.ctl.Journal.Save(q);e!=nil{t.Fatal(e)}
 saved,e:=f.ctl.Journal.Load();if e!=nil||saved==nil{t.Fatal(e)}
 x,y,e:=DecodeForward(*saved);if e!=nil||!reflect.DeepEqual(a,x)||!reflect.DeepEqual(b,y){t.Fatal("journal round trip",e)}
 if _,e=g.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("ordinary intent recovery accepted %v",e)}
 if _,e=f.gate.Recover(ctx,f.ctl);!errors.Is(e,control.ErrRecoveryRequired)||f.k.writes!=n{t.Fatalf("ordinary recovery accepted %v",e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||!reflect.DeepEqual(st,prior){t.Fatal("committed state changed",e)}
 bad:=*saved;bad.Phase="prepare";if bad.Validate()==nil{t.Fatal("forward payload accepted as normal")}
 bad=*saved;bad.Phase="forward_rules";if bad.Validate()==nil{t.Fatal("unconfirmed stages accepted")}
 bad=*saved;bad.Firewall=&control.FirewallRecord{Before:saved.Firewall.Before,After:saved.Firewall.After};bad.Firewall.After.AffectedMACs=[]string{"02:00:00:00:00:99"}
 if _,_,e=DecodeForward(bad);e==nil{t.Fatal("noncanonical guard accepted")}
 bad=*saved;bad.Identity=&control.RecoveryIdentity{BootID:saved.Identity.BootID,BeforeDigest:saved.Identity.AfterDigest,AfterDigest:saved.Identity.BeforeDigest}
 if bad.Validate()==nil{t.Fatal("changed digest accepted")}
}
func TestForwardNativeRuleAndScopeRefusal(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 prior,e:=f.store.Load(integrationBoot);if e!=nil||prior==nil{t.Fatal(e)}
 files.raw="<1>Online>192.0.2.10>>WGC2"
 s:=intentSample(t,f,p,1300);n:=f.k.writes
 if _,e=g.InspectForward(ctx,p,s);e==nil||f.k.writes!=n{t.Fatalf("stale native base accepted %v",e)}
 f.k.nativeBase["192.0.2.10"]="wgc2"
 s=intentSample(t,f,p,1310);cur:=discovery.Read(ctx,f.k,f.gate.Files,1310)
 lan:=firewall.LAN{Interface:"br0",Local4:[]string{"192.0.3.0/24"},Local6:prior.LAN.Local6}
 if _,e=PrepareForward(p,integrationBoot,*prior,s,cur,lan,1310);e==nil{t.Fatal("LAN change accepted")}
 cur.Neighbors=nil
 if _,e=PrepareForward(p,integrationBoot,*prior,s,cur,prior.LAN,1310);e==nil{t.Fatal("unobserved host accepted")}
 if _,e=g.InspectForward(ctx,p,s);e!=nil{t.Fatal(e)}
 f.k.tables["iptables/filter"].chains["NX4FB"]=nil
 if _,e=g.InspectForward(ctx,p,s);e==nil||f.k.writes!=n{t.Fatalf("foreign staged name accepted %v",e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("read-only proposal wrote journal %+v %v",j,e)}
}
func TestForwardRejectsRestorableOverlayAndMembershipChange(t *testing.T){
 ctx:=context.Background();f,_,g,p:=overlayIntentFixture(t)
 s:=intentSample(t,f,p,1600);n:=f.k.writes
 if _,e:=g.InspectForward(ctx,p,s);e==nil||f.k.writes!=n{t.Fatalf("overlay accepted %v",e)}
 f2,files,g2,p2:=intentExecutionFixture(t)
 files.raw="<1>Online>192.0.2.10>>WGC2"+secondHost;f2.k.nativeBase["192.0.2.10"]="wgc2";f2.k.nativeBase["192.0.2.11"]="wgc2"
 s=intentSample(t,f2,p2,1300);n=f2.k.writes
 if _,e:=g2.InspectForward(ctx,p2,s);e==nil||f2.k.writes!=n{t.Fatalf("membership change accepted %v",e)}
}
