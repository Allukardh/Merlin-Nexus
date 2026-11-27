package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)

func TestInspectPartialReverseAfterFailedForwardProof(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 v,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||v.Record==nil{t.Fatal(v,e)}
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"{r.after=nil;f.k.nativeReturnWrong6=true}}
 result,e:=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*v.Record)
 if !errors.Is(e,control.ErrRecoveryRequired)||result.Complete||result.Committed{t.Fatal(result,e)}
 origin,x:=expandedPending(t,f,"partial_verify")
 n:=f.k.writes
 if _,e=g.InspectPendingPartialRemoval(ctx,f.ctl,p,x);e==nil{t.Fatal("failed forward proof accepted")}
 rr:=&retirementProofRunner{k:f.k};g.Runner=rr
 out,e:=g.InspectPartialReverse(ctx,f.ctl,p,x)
 if e!=nil||out.Plan==nil||!out.EvidenceComplete||!out.Retained.Complete||out.ApplyEnabled||out.Plan.OriginFingerprint!=x{t.Fatal(out,e)}
 refuse:=func(digest string){t.Helper();o,e:=g.InspectPartialReverse(ctx,f.ctl,p,digest);if e==nil||o.Plan!=nil||o.EvidenceComplete||o.Retained.Complete||o.ApplyEnabled{t.Fatal(o,e)}}
 refuse("stale")
 lock,e:=runlock.Acquire(f.ctl.LockPath);if e!=nil{t.Fatal(e)}
 refuse(x);if e=lock.Release();e!=nil{t.Fatal(e)}
 raw:=files.raw;files.raw=raw+"<0>Other>192.0.2.99>>WGC3";refuse(x);files.raw=raw
 rr.onRoute=func(args []string)(string,bool){
  if args[0]=="-6"&&args[5]=="2001:db8::11"{return "2606:4700:4700::1111 dev wgc5 table wgc5",true}
  return "",false
 }
 refuse(x);rr.onRoute=nil
 rr.onRoute=func(args []string)(string,bool){files.raw=raw+"<0>Other>192.0.2.99>>WGC3";return "",false}
 refuse(x);rr.onRoute=nil;files.raw=raw
 if again,e:=g.InspectPartialReverse(ctx,f.ctl,p,x);e!=nil||!reflect.DeepEqual(again,out){t.Fatal(again,e)}
 if f.k.writes!=n{t.Fatal("advisory reverse inspection wrote kernel")}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
}
