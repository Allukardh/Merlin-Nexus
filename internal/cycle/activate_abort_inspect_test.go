package cycle

import(
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

func initialAbortFixture(t *testing.T,idle bool,phase string)(recoveryFixture,*changingFiles,IntentGate,config.AdaptiveProfile,*runtime.Record,control.Record){
 t.Helper()
 ctx:=context.Background()
 f,files,g,p,prior,r:=cancelFixture(t,idle,5)
 d:=firewall.Driver{Runner:f.k}
 for _,v:=range r.Firewall.After.Temporary{
  if e:=d.AttachFirst(ctx,v);e!=nil{t.Fatal(e)}
  r.Activation.Guards=append(r.Activation.Guards,control.StageEvidence{Name:v.Name,Status:"attached"})
 }
 rules:=r.After.IPv6
 if phase=="activate_rules"{rules=rules[:1]}
 if e:=kernelrules.Reconcile(ctx,f.k,kernelrules.V6,nil,rules);e!=nil{t.Fatal(e)}
 if phase!="activate_rules"{
  finals:=r.Firewall.After.Final
  if phase=="activate_attach"{finals=finals[:1]}
  for _,v:=range finals{if e:=d.AttachFirst(ctx,v);e!=nil{t.Fatal(e)}}
 }
 r.Phase=phase
 if e:=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
 j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
 files.raw=expandedZero
 delete(f.k.nativeBase,"192.0.2.10");delete(f.k.nativeBase,"192.0.2.11")
 f.k.now+=10
 return f,files,g,p,prior,*j
}
func TestInspectGuardedInitialAbortMatrix(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{
  for _,phase:=range []string{"activate_rules","activate_attach","activate_verify"}{
   f,files,g,p,prior,r:=initialAbortFixture(t,idle,phase)
   x,e:=control.RecordFingerprint(r);if e!=nil{t.Fatal(e)}
   n:=f.k.writes
   v,e:=g.InspectInitialAbort(ctx,f.ctl,p,x)
   if e!=nil||v.Plan==nil||!v.Routes.Complete||v.ApplyEnabled||v.Plan.ApplyEnabled||v.Plan.PriorAbsent==idle||v.Plan.OriginalFingerprint!=x||v.Plan.OriginalPhase!=phase||len(v.Plan.Hosts)!=2||len(v.Routes.Devices)!=2||v.Plan.SelectedFingerprint==v.Plan.ZeroFingerprint{t.Fatal(idle,phase,v,e)}
   for _,h:=range v.Routes.Devices{if !h.Complete||len(h.PriorMarkedIPv6)!=0||len(h.NativeIPv6)==0{t.Fatal(h)}}
   if f.k.writes!=n||files.raw!=expandedZero{t.Fatal("inspection mutated kernel or native selection")}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal("inspection changed prior",st,e)}
   if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||!reflect.DeepEqual(*j,r){t.Fatal("inspection changed journal",j,e)}
   i,e:=g.InspectLifecycle(ctx,f.ctl,p)
   if e!=nil||i.Proposal.Action!="blocked"||i.PendingDigest!=x{t.Fatal("automatic lifecycle must remain blocked",i,e)}
  }
 }
}
func TestInitialAbortRefusesChangedOrUnprovenEvidence(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior,r:=initialAbortFixture(t,false,"activate_rules")
 x,e:=control.RecordFingerprint(r);if e!=nil{t.Fatal(e)}
 refuse:=func(label,digest string){
  t.Helper();n:=f.k.writes
  v,e:=g.InspectInitialAbort(ctx,f.ctl,p,digest)
  if e==nil||v.Plan!=nil||v.Routes.Complete||v.ApplyEnabled||f.k.writes!=n{t.Fatal(label,v,e)}
 }
 refuse("wrong fingerprint","wrong")
 l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 refuse("busy lock",x);if e=l.Release();e!=nil{t.Fatal(e)}
 files.raw="";refuse("raw empty",x)
 files.raw=firstHost;refuse("selection not zero",x);files.raw=expandedZero
 f.k.nativeBase["192.0.2.11"]="wgc2";refuse("stale native rule",x);delete(f.k.nativeBase,"192.0.2.11")
 f.k.offline=true;refuse("offline",x);f.k.offline=false
 f.k.nativeReturnWrong6=true;refuse("native route mismatch",x);f.k.nativeReturnWrong6=false
 d:=firewall.Driver{Runner:f.k}
 if e=d.Detach(ctx,r.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 refuse("lost guard",x)
 if e=d.AttachFirst(ctx,r.Firewall.After.Temporary[1]);e!=nil{t.Fatal(e)}
 f.k.rules["-6"][12105]=[]string{"from","all","fwmark","0x50000/0xf0000","lookup","wgc5"}
 refuse("foreign reserved rule",x);delete(f.k.rules["-6"],12105)
 runner:=&retirementProofRunner{k:f.k};g.Runner=runner
 runner.onRoute=func(args []string)(string,bool){
  if args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true};return "",false
 }
 refuse("second host",x)
 runner.onRoute=func(args []string)(string,bool){files.raw+="<0>Other>192.0.2.99>>WGC1";return "",false}
 refuse("intent changes during proof",x);files.raw=expandedZero;runner.onRoute=nil
 v,e:=g.InspectInitialAbort(ctx,f.ctl,p,x);if e!=nil||v.Plan==nil||!v.Routes.Complete{t.Fatal(v,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||j==nil||!reflect.DeepEqual(*j,r){t.Fatal(j,e)}
}
func TestPrepareInitialAbortRefusesPersistenceAndPriorSubstitution(t *testing.T){
 ctx:=context.Background()
 f,files,_,p,prior,r:=initialAbortFixture(t,true,"activate_verify")
 s:=discovery.Read(ctx,f.k,files,f.k.now)
 _,b,e:=DecodeActivation(r);if e!=nil{t.Fatal(e)}
 for _,phase:=range []string{"activate_prepare","activate_guard","activate_persist","activate_release","activate_cleanup","activate_cancel"}{
  bad:=r;bad.Phase=phase
  if v,e:=PrepareInitialAbort(p,integrationBoot,prior,bad,s,b.LAN,f.k.now);e==nil||v.ApplyEnabled{t.Fatal(phase,v,e)}
 }
 for _,st:=range []*runtime.Record{nil,&b}{
  if v,e:=PrepareInitialAbort(p,integrationBoot,st,r,s,b.LAN,f.k.now);e==nil||v.ApplyEnabled{t.Fatal(v,e)}
 }
 if _,e=PrepareInitialAbort(p,"wrong",prior,r,s,b.LAN,f.k.now);!errors.Is(e,runtime.ErrDifferentBoot){t.Fatal(e)}
 if _,e=PrepareInitialAbort(p,integrationBoot,prior,r,s,b.LAN,f.k.now-1000);e==nil{t.Fatal("regressed clock")}
 bad:=r;fw:=*r.Firewall;bad.Firewall=&fw;fw.After.AffectedMACs=[]string{"02:00:00:00:00:98","02:00:00:00:00:99"}
 if _,e=PrepareInitialAbort(p,integrationBoot,prior,bad,s,b.LAN,f.k.now);e==nil{t.Fatal("noncanonical scope")}
}
