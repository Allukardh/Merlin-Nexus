package cycle

import (
 "bytes"
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

func TestManualPartialInitialWireAndExecution(t *testing.T){
 ctx:=context.Background()
 for _,overlay:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,overlay)
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Proposal.Action!="plan_partial_removal"{t.Fatal(life,e)}
  n:=f.k.writes;raw:=files.raw
  for _,selection:=range []ManualPartialSelection{"",SelectManualPartialForward,SelectManualPartialReverseStart,SelectManualPartialReverseResume}{
   v,e:=g.InspectManualPartial(ctx,f.ctl,p,life,selection)
   if e==nil||len(v.Evidence)!=0||v.Fingerprint!=""||f.k.writes!=n{t.Fatal(v,e)}
  }
  obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,SelectManualPartialInitial);if e!=nil{t.Fatal(e)}
  decoded,e:=DecodeManualPartialEvidence(obs.Evidence,obs.Fingerprint)
  if e!=nil||decoded.Initial==nil||decoded.Pending!=nil||decoded.ApplyEnabled||!decoded.Initial.EvidenceComplete{t.Fatal(decoded,e)}
  round,e:=EncodeManualPartialEvidence(decoded);if e!=nil||!reflect.DeepEqual(round,obs){t.Fatal(round,e)}
  refuse:=func(op ManualPartialOperation,data []byte,fp string){
   t.Helper();v,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,op,data,fp)
   if e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
   if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
   if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  }
  for _,op:=range []ManualPartialOperation{"",ManualPartialForwardResume,ManualPartialReverseStart,ManualPartialReverseResume,ManualPartialOperation(SelectManualPartialInitial)}{refuse(op,obs.Evidence,obs.Fingerprint)}
  refuse(ManualPartialForwardStart,obs.Evidence,"")
  refuse(ManualPartialForwardStart,obs.Evidence,"stale")
  refuse(ManualPartialForwardStart,nil,obs.Fingerprint)
  refuse(ManualPartialForwardStart,make([]byte,MaxManualPartialEvidenceBytes+1),obs.Fingerprint)
  // Recompute hash to test syntax/shape, not merely a stale hash.
  for _,bad:=range [][]byte{
   append(append([]byte{},obs.Evidence...),[]byte(" {}")...),
   append([]byte(`{"schema":1,`),obs.Evidence[1:]...),
   append([]byte(`{"unknown":false,`),obs.Evidence[1:]...),
   bytes.Replace(obs.Evidence,[]byte(`"schema":1`),[]byte(`"schema":2`),1),
   bytes.Replace(obs.Evidence,[]byte(`"schema":1`),[]byte(`"Schema":1`),1),
   bytes.Replace(obs.Evidence,[]byte(`"apply_enabled":false`),[]byte(`"apply_enabled":true`),1),
  }{refuse(ManualPartialForwardStart,bad,fmt.Sprintf("%x",sha256.Sum256(bad)))}
  // Even a recomputed fingerprint is not an authorization.
  bad:=decoded;bad.Target4="9.9.9.9"
  forged,e:=EncodeManualPartialEvidence(bad);if e!=nil{t.Fatal(e)}
  refuse(ManualPartialForwardStart,forged.Evidence,forged.Fingerprint)
  bad=decoded;bad.ProfileFingerprint="different"
  forged,e=EncodeManualPartialEvidence(bad);if e!=nil{t.Fatal(e)}
  refuse(ManualPartialForwardStart,forged.Evidence,forged.Fingerprint)
  other,e:=config.Adaptive("stability");if e!=nil{t.Fatal(e)}
  if other.Name==p.Name{other,e=config.Adaptive("performance");if e!=nil{t.Fatal(e)}}
  if v,e:=executeConfirmedManualTest(ctx,g,f.ctl,other,ManualPartialForwardStart,obs.Evidence,obs.Fingerprint);e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
  f.k.now+=10
  var pretty bytes.Buffer;if e=json.Indent(&pretty,obs.Evidence,"","  ");e!=nil{t.Fatal(e)}
  done,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,pretty.Bytes(),obs.Fingerprint)
  if e!=nil||!done.Complete||done.Forward==nil||!done.Forward.Committed||done.Reverse!=nil||files.raw!=raw{t.Fatal(done,e)}
  assertPartialDone(t,f,*decoded.Initial.Removal.Plan)
 }
}

func TestManualPartialPendingWireChoicesAndReplay(t *testing.T){
 ctx:=context.Background()
 for _,reverse:=range []bool{false,true}{
  f,files,g,p,prior:=partialProofFixture(t,true)
  a,e:=g.InspectPartialRemoval(ctx,f.ctl,p);if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
  g.Runner=f.k
  origin,_:=expandedPending(t,f,"partial_rules")
  life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
  selection,operation:=SelectManualPartialForward,ManualPartialForwardResume
  if reverse{selection,operation=SelectManualPartialReverseStart,ManualPartialReverseStart}
  obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,selection);if e!=nil{t.Fatal(e)}
  decoded,e:=DecodeManualPartialEvidence(obs.Evidence,obs.Fingerprint)
  if e!=nil||decoded.Pending==nil||decoded.Initial!=nil||decoded.ApplyEnabled{t.Fatal(decoded,e)}
  n:=f.k.writes;raw:=files.raw
  for _,op:=range []ManualPartialOperation{"",ManualPartialForwardStart,ManualPartialForwardResume,ManualPartialReverseStart,ManualPartialReverseResume}{
   if op==operation{continue}
   v,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,op,obs.Evidence,obs.Fingerprint)
   if e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
  }
  if j,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(j,&origin){t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  if reverse{
   r:=&abortMutationRunner{k:f.k};g.Runner=r
   adds:=0;r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"{adds++;if adds==1{panic("manual reverse interrupted")}}}
   func(){defer func(){if recover()!="manual reverse interrupted"{t.Fatal("expected interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint)}()
   n=f.k.writes
   v,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint);if e==nil||v.Complete||f.k.writes!=n{t.Fatal(v,e)}
   life,e=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
   obs,e=g.InspectManualPartial(ctx,f.ctl,p,life,SelectManualPartialReverseResume);if e!=nil{t.Fatal(e)}
   operation=ManualPartialReverseResume
   v,e=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint)
   if e!=nil||!v.Complete||v.Reverse==nil||!v.Reverse.Restored||v.Forward!=nil||adds!=1{t.Fatal(v,e,adds)}
   assertPartialReverseDone(t,f,prior,*a.Plan)
  }else{
   v,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint)
   if e!=nil||!v.Complete||v.Forward==nil||!v.Forward.Committed||v.Reverse!=nil{t.Fatal(v,e)}
   assertPartialDone(t,f,*a.Plan)
  }
  n=f.k.writes
  v,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint)
  if e==nil||v.Complete||f.k.writes!=n||files.raw!=raw{t.Fatal(v,e)}
 }
}


func TestManualPartialEvidenceCannotAuthorizeByHashAlone(t *testing.T){
 ctx:=context.Background();f,files,g,p,prior:=partialProofFixture(t,true)
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil{t.Fatal(e)}
 obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,SelectManualPartialInitial);if e!=nil{t.Fatal(e)}
 n:=f.k.writes;raw:=files.raw
 v,e:=DecodeManualPartialEvidence(obs.Evidence,obs.Fingerprint);if e!=nil{t.Fatal(e)}
 v.Initial.Removal.Routes.Retained.Devices[0].IPv4.ObservedEgress="wgc5"
 forged,e:=EncodeManualPartialEvidence(v);if e!=nil{t.Fatal(e)}
 refuse:=func(data []byte,fp string){
  t.Helper();out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,data,fp)
  if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if j,e:=f.ctl.Journal.Load();e!=nil||j!=nil{t.Fatal(j,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 }
 refuse(forged.Evidence,forged.Fingerprint)
 // Duplicate field inside an opaque embedded runtime record must not
 // be accepted merely because a caller supplies a recomputed digest.
 v,e=DecodeManualPartialEvidence(obs.Evidence,obs.Fingerprint);if e!=nil{t.Fatal(e)}
 r:=v.Initial.Removal.Record
 r.PartialRemoval.Before=append([]byte(`{"schema":1,`),r.PartialRemoval.Before[1:]...)
 if _,e=EncodeManualPartialEvidence(v);e==nil{t.Fatal("duplicate raw record field accepted")}
 files.raw=raw+"<0>Other>192.0.2.99>>WGC3";refuse(obs.Evidence,obs.Fingerprint);files.raw=raw
 done,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,obs.Evidence,obs.Fingerprint)
 if e!=nil||!done.Complete||files.raw!=raw{t.Fatal(done,e)}
}

// Test-only helper: all existing wire/boundary tests exercise the
// confirmation-bound entry. Production callers supply acknowledgements.
func executeConfirmedManualTest(ctx context.Context,g IntentGate,c control.Controller,p config.AdaptiveProfile,op ManualPartialOperation,raw []byte,fp string)(ManualPartialResult,error){
 return g.ExecuteManualPartial(ctx,c,p,ManualPartialConfirmation{Operation:op,Fingerprint:fp,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true},raw,fp)
}
