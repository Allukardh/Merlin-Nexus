package cycle

import(
 "context"
 "errors"
 "reflect"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

type retirementProofRunner struct{
 k *fullKernel
 calls []string
 onRoute func([]string)(string,bool)
}
func(r *retirementProofRunner)Run(ctx context.Context,cmd string,args ...string)(string,error){
 key:=cmd+" "+strings.Join(args," ");r.calls=append(r.calls,key)
 if cmd=="ping"||cmd=="ping6"{return "",errors.New("unexpected packet probe")}
 if cmd=="ip"&&len(args)>2&&args[1]=="route"&&args[2]=="get"&&r.onRoute!=nil{
  if v,ok:=r.onRoute(args);ok{return v,nil}
 }
 return r.k.Run(ctx,cmd,args...)
}
func TestInspectExpandedRetirementMixedActualPolicy(t *testing.T){
 ctx:=context.Background();f,files,g,p,a:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 n:=f.k.writes
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p)
 if e!=nil||v.Record==nil||v.Record.RetirementMode!=control.RetirementForwardOnly||v.ApplyEnabled||!v.Routes.Complete||v.Routes.ApplyEnabled||len(v.Routes.Devices)!=2{t.Fatal(v,e)}
 if v.Routes.Devices[0].IPv4.ExpectedEgress!="wgc2"||v.Routes.Devices[1].IPv4.ExpectedEgress!="ppp0"{t.Fatal(v.Routes.Devices)}
 for _,d:=range v.Routes.Devices{if len(d.PriorMarkedIPv6)!=1||len(d.NativeIPv6)!=1||!d.Complete{t.Fatal(d)}}
 if f.k.writes!=n{t.Fatal("inspection wrote kernel")}
 for _,c:=range r.calls{if strings.HasPrefix(c,"ping"){t.Fatal("packet probe",c)}}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("inspection wrote journal",e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("inspection wrote state",e)}
 // A late mismatch on the second host must revoke the entire proposal.
 r.onRoute=func(args []string)(string,bool){if args[0]=="-4"&&args[5]=="192.0.2.11"{return "1.1.1.1 dev wgc2 table wgc2",true};return "",false}
 v,e=g.InspectExpandedRetirement(ctx,f.ctl,p)
 if e==nil||v.Record!=nil||v.Routes.Complete||f.k.writes!=n{t.Fatal(v,e)}
 r.onRoute=nil
 if v,e=g.InspectExpandedRetirement(ctx,f.ctl,p);e!=nil||v.Record==nil||!v.Routes.Complete{t.Fatal("fresh retry",v,e)}
}
func TestInspectExpandedRetirementRefusals(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"neighbor missing","marked route wrong","native route wrong","intent changed during proof","native rule changed during proof","clock regressed","chain missing","lock busy","pending journal"}{
  t.Run(kind,func(t *testing.T){
   f,files,g,p,a:=removalFixture(t)
   files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
   delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
   r:=&retirementProofRunner{k:f.k};g.Runner=r
   var pending *control.Record
   switch kind{
   case "neighbor missing":f.k.offline=true
   case "marked route wrong":f.k.priorRouteWrong6=true
   case "native route wrong":f.k.nativeReturnWrong6=true
   case "intent changed during proof":r.onRoute=func([]string)(string,bool){files.raw=firstHost;return "",false}
   case "native rule changed during proof":r.onRoute=func([]string)(string,bool){f.k.nativeBase["192.0.2.11"]="wgc1";return "",false}
   case "clock regressed":r.onRoute=func([]string)(string,bool){f.k.now=1899;return "",false}
   case "chain missing":delete(f.k.tables["iptables/filter"].chains,a.Kernel.Chains[0].Name)
   case "lock busy":
    l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)};defer l.Release()
   case "pending journal":
    s:=discovery.Read(ctx,f.k,files,1900)
    q,e:=PrepareExpandedIdleRelease(p,integrationBoot,a,s,a.LAN,1900);if e!=nil{t.Fatal(e)}
    j,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
    if e=f.ctl.Journal.Save(j);e!=nil{t.Fatal(e)}
    pending,e=f.ctl.Journal.Load();if e!=nil{t.Fatal(e)}
   }
   n:=f.k.writes
   v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p)
   if e==nil||v.Record!=nil||v.Routes.Complete||v.ApplyEnabled||f.k.writes!=n{t.Fatal(v,e)}
   if (kind=="lock busy"||kind=="pending journal")&&len(r.calls)!=0{t.Fatal("unexpected runner calls",r.calls)}
   if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,pending){t.Fatal("journal changed",e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("state changed",e)}
  })
 }
}
func TestExpandedRetirementPostRouteProof(t *testing.T){
 ctx:=context.Background();f,files,g,p,a:=removalFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1<0>Other>192.0.2.11>>WGC2"
 delete(f.k.nativeBase,"192.0.2.11");f.k.now=1900
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 // This tests only the route proof boundary, not the transaction. Emulate
 // the post-removal ledger directly in the simulated kernel, with no writer.
 l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)};defer l.Release()
 n:=f.k.writes
 if out,e:=g.proveExpandedRetirementRoutes(ctx,*v.Record,false);e==nil||out.Complete{t.Fatal("accepted prior ledger",out,e)}
 for _,rules:=range f.k.rules{for priority:=range rules{delete(rules,priority)}}
 r:=&retirementProofRunner{k:f.k};g.Runner=r
 out,e:=g.proveExpandedRetirementRoutes(ctx,*v.Record,false)
 if e!=nil||!out.Complete||len(out.Devices)!=2{t.Fatal(out,e)}
 for _,d:=range out.Devices{if d.IPv4.ExpectedEgress!="ppp0"||len(d.PriorMarkedIPv6)!=0||!d.Complete{t.Fatal(d)}}
 r.onRoute=func(args []string)(string,bool){if args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true};return "",false}
 if out,e=g.proveExpandedRetirementRoutes(ctx,*v.Record,false);e==nil||out.Complete{t.Fatal("accepted second host mismatch",out,e)}
 r.onRoute=nil
 if out,e=g.proveExpandedRetirementRoutes(ctx,*v.Record,false);e!=nil||!out.Complete{t.Fatal(out,e)}
 if f.k.writes!=n{t.Fatal("proof wrote kernel")}
 if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal("proof wrote journal",e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("proof wrote state",e)}
}
func TestInspectExpandedRetirementSingleModes(t *testing.T){
 ctx:=context.Background();f,files,g,p:=intentExecutionFixture(t)
 files.raw="<0>Online>192.0.2.10>>WGC1";delete(f.k.nativeBase,"192.0.2.10");f.k.now=1300
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p)
 if e!=nil||v.Record==nil||v.Record.RetirementMode!=control.RetirementForwardOnly||!v.Routes.Complete{t.Fatal(v,e)}
 f,_,g,p,a:=retireFixture(t)
 v,e=g.InspectExpandedRetirement(ctx,f.ctl,p)
 if e!=nil||v.Record==nil||v.Record.RetirementMode!=control.RetirementRestorable||!v.Routes.Complete{t.Fatal(v,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("state changed",e)}
}

func TestExpandedRestoredPriorProof(t *testing.T){
 ctx:=context.Background();f,_,g,p,a:=retireFixture(t)
 v,e:=g.InspectExpandedRetirement(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 r:=guardedRetirementJournal(t,*v.Record)
 r.Phase="retire_rollback"
 l,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)};defer l.Release()
 // Only route evidence is exercised here. The eventual rollback executor
 // must still validate live chain order, guards, and committed side.
 n:=f.k.writes
 f.k.nativeReturnWrong6=true
 out,e:=g.proveExpandedRestoredRoutes(ctx,r)
 if e!=nil||!out.Complete||len(out.Devices)!=1||len(out.Devices[0].NativeIPv6)!=0{t.Fatal(out,e)}
 if out,e=g.proveExpandedRetirementRoutes(ctx,r,true);e==nil||out.Complete{t.Fatal("pre-cutover accepted failed native route",out,e)}
 f.k.priorRouteWrong6=true
 if out,e=g.proveExpandedRestoredRoutes(ctx,r);e==nil||out.Complete{t.Fatal("restored prior wrong route accepted",out,e)}
 f.k.priorRouteWrong6=false
 r.Phase="retire_rules"
 if out,e=g.proveExpandedRestoredRoutes(ctx,r);e==nil||out.Complete{t.Fatal("unrelated phase accepted",out,e)}
 if f.k.writes!=n{t.Fatal("proof wrote kernel")}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&a){t.Fatal("proof changed state",e)}
 f2,p2,a2,s2:=expandedRetirementFixture(t,1,true)
 q,e:=PrepareExpandedIdleRelease(p2,integrationBoot,a2,s2,a2.LAN,1600);if e!=nil{t.Fatal(e)}
 mixed,e:=ExpandedRetirementRecord(q.Before,q.After);if e!=nil{t.Fatal(e)}
 if out,e=g.proveExpandedRestoredRoutes(ctx,mixed);e==nil||out.Complete{t.Fatal("mixed prior accepted",out,e)}
 _=f2
}
