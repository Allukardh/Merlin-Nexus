package cycle

import(
 "context"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestPendingInitialAbortProofBoundary(t *testing.T){
 ctx:=context.Background()
 for _,idle:=range []bool{false,true}{
  f,files,g,p,prior,original:=initialAbortFixture(t,idle,"activate_rules")
  x,e:=control.RecordFingerprint(original);if e!=nil{t.Fatal(e)}
  i,e:=g.InspectInitialAbort(ctx,f.ctl,p,x);if e!=nil||i.Record==nil{t.Fatal(i,e)}
  r:=*i.Record
  save:=func()string{
   t.Helper();if e:=f.ctl.Journal.Save(r);e!=nil{t.Fatal(e)}
   j,e:=f.ctl.Journal.Load();if e!=nil||j==nil{t.Fatal(j,e)}
   x,e:=control.RecordFingerprint(*j);if e!=nil{t.Fatal(e)}
   return x
  }
  digest:=save()
  runner:=&retirementProofRunner{k:f.k};g.Runner=runner
  n:=f.k.writes
  refuse:=func(label,x string){
   t.Helper()
   out,e:=g.InspectPendingInitialAbort(ctx,f.ctl,p,x)
   if e==nil||out.EvidenceComplete||out.Routes.Complete||out.ApplyEnabled||f.k.writes!=n{t.Fatal(label,out,e)}
  }
  refuse("wrong digest","wrong")
  if len(runner.calls)!=0{t.Fatal("stale digest reached runner")}
  lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
  refuse("busy",digest);if e=lock.Release();e!=nil{t.Fatal(e)}
  if len(runner.calls)!=0{t.Fatal("busy reached runner")}
  files.raw=expandedZero+"<0>Other>192.0.2.99>>WGC1";refuse("changed zero selection",digest);files.raw=expandedZero
  f.k.nativeReturnWrong6=true
  out,e:=g.InspectPendingInitialAbort(ctx,f.ctl,p,digest)
  if e!=nil||!out.EvidenceComplete||out.NativeProofRequired||out.Routes.Complete||out.PriorAbsent==idle{t.Fatal(out,e)}
  r.Phase="activate_abort_rules";digest=save()
  if out,e=g.InspectPendingInitialAbort(ctx,f.ctl,p,digest);e!=nil||!out.EvidenceComplete||out.NativeProofRequired{t.Fatal(out,e)}
  r.Phase="activate_abort_verify";digest=save()
  refuse("nonempty ledger at verify",digest)
  // Fixture-only convergence of the known ledger; no abort executor yet.
  if e=kernelrules.Reconcile(ctx,f.k,kernelrules.V6,r.InitialAbort.InitialLedger.IPv6,nil);e!=nil{t.Fatal(e)}
  n=f.k.writes
  refuse("native proof fails",digest)
  f.k.nativeReturnWrong6=false
  out,e=g.InspectPendingInitialAbort(ctx,f.ctl,p,digest)
  if e!=nil||!out.EvidenceComplete||!out.NativeProofRequired||!out.Routes.Complete||len(out.Routes.Devices)!=2||out.ApplyEnabled{t.Fatal(out,e)}
  runner.onRoute=func(args []string)(string,bool){
   if args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc2 table wgc2",true};return "",false
  }
  refuse("second host native proof fails",digest)
  runner.onRoute=nil
  if out,e=g.InspectPendingInitialAbort(ctx,f.ctl,p,digest);e!=nil||!out.EvidenceComplete||!out.Routes.Complete{t.Fatal(out,e)}
  if f.k.writes!=n||!f.k.guarded(){t.Fatal("inspection changed protection")}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,prior){t.Fatal(st,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j==nil{t.Fatal(j,e)}else if x,e:=control.RecordFingerprint(*j);e!=nil||x!=digest{t.Fatal("journal changed",e)}
  decoded,e:=DecodeInitialAbort(r);if e!=nil{t.Fatal(e)}
  if e=f.store.Save(decoded.Abandoned,integrationBoot);e!=nil{t.Fatal(e)}
  refuse("active commit substituted",digest)
 }
}
