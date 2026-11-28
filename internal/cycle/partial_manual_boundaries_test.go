package cycle

import (
 "bytes"
 "context"
 "encoding/json"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
)

// Round-trip both compact and pretty documents at the actual live
// boundary. Preserve exact typed evidence, including nil slices/maps.
func manualBoundaryEvidence(t *testing.T,ctx context.Context,g IntentGate,c control.Controller,p config.AdaptiveProfile,selection ManualPartialSelection) (ManualPartialObservation,ManualPartialEvidence){
 t.Helper()
 life,e:=g.InspectLifecycle(ctx,c,p);if e!=nil{t.Fatal(e)}
 obs,e:=g.InspectManualPartial(ctx,c,p,life,selection);if e!=nil{t.Fatal(life.PendingPhase,e)}
 v,e:=DecodeManualPartialEvidence(obs.Evidence,obs.Fingerprint);if e!=nil{t.Fatal(e)}
 var pretty bytes.Buffer
 if e=json.Indent(&pretty,obs.Evidence,"","  ");e!=nil{t.Fatal(e)}
 again,e:=DecodeManualPartialEvidence(pretty.Bytes(),obs.Fingerprint);if e!=nil||!reflect.DeepEqual(v,again){t.Fatal("formatted evidence differs",e)}
 encoded,e:=EncodeManualPartialEvidence(again);if e!=nil||!reflect.DeepEqual(encoded,obs){t.Fatal("wire round trip differs",e)}
 obs.Evidence=pretty.Bytes()
 // Exercise presentation on every already covered actual durable phase,
 // including four-host and shared mark fixtures, without repeating their
 // expensive simulator setup solely for display coverage.
 review,e:=ReviewManualPartialEvidence(obs.Evidence,obs.Fingerprint)
 if e!=nil||review.ApplyEnabled||!review.RecordedEvidenceOnly||!review.FreshProofRequired||review.Option.Selection!=selection||review.Fingerprint!=obs.Fingerprint||review.CanonicalBytes!=len(encoded.Evidence){t.Fatal(review,e)}
 if review.FullScopeRouteProof!=(review.ProofBoundary!="retained_only")||review.RetainedDevicesProved==0||review.FullScopeRouteProof!=(review.RemovedDevicesProved>0){t.Fatal(review)}
 display,e:=json.Marshal(review);if e!=nil||len(display)>2048{t.Fatal("unbounded display",len(display),e)}
 available:=DescribeManualPartialAvailability(life)
 offered:=false;for _,o:=range available.Options{if o==review.Option{offered=true}}
 if !offered||available.ApplyEnabled{t.Fatal(available,review)}
 options,e:=ReviewManualPartialOptions(obs.Evidence,obs.Fingerprint)
 if e!=nil||options.ApplyEnabled||!options.RecordedEvidenceOnly||!options.FreshProofRequired||!options.OtherOptionsRequireInspection||options.Selected!=review.Option||options.Fingerprint!=review.Fingerprint||options.SelectedProofBoundary!=review.ProofBoundary||!reflect.DeepEqual(options.Availability,available){t.Fatal(options,e)}
 confirmation:=ManualPartialConfirmation{Operation:review.Option.Operation,Fingerprint:review.Fingerprint,AcknowledgeFreshProofRequired:true,AcknowledgeNativeSelectionUnchanged:true}
 prepared,e:=PrepareManualPartialConfirmation(obs.Evidence,obs.Fingerprint,confirmation)
 if e!=nil||prepared.ApplyEnabled||!prepared.RecordedEvidenceOnly||!prepared.FreshProofRequired||prepared.Selected!=review.Option||prepared.Confirmation!=confirmation||prepared.ProofBoundary!=review.ProofBoundary||prepared.FullScopeRouteProof!=review.FullScopeRouteProof{t.Fatal(prepared,e)}
 for _,value:=range []any{options,prepared}{
  b,e:=json.MarshalIndent(value,"","  ");if e!=nil||len(b)+1>2048{t.Fatal("unbounded operator presentation",len(b),e)}
 }
 return obs,v
}

func TestManualPartialForwardDurableBoundaries(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"prepare","guard","attach","detach","rule","verify","persist_before","persist_after","release","cleanup"}{t.Run(kind,func(t *testing.T){
  f,files,g,p,prior:=partialProofFixture(t,true)
  initial,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
  a:=v.Initial.Removal
  rec:=*a.Record
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  phase:="";hits:=0
  matches:=func(cmd string,args []string)bool{
   if kind=="rule"||kind=="verify"{return cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="del"}
   if len(args)<4{return false}
   switch kind{
   case "guard":return cmd=="iptables"&&args[2]=="-I"&&args[len(args)-1]==rec.Firewall.After.Temporary[0].Name
   case "attach":return cmd=="iptables"&&args[2]=="-I"&&args[len(args)-1]==rec.Firewall.After.Final[0].Name
   case "detach":return cmd=="iptables"&&args[2]=="-D"&&args[len(args)-1]==rec.Firewall.Before[0].Name
   case "release":return cmd=="iptables"&&args[2]=="-D"&&args[len(args)-1]==rec.Firewall.After.Temporary[0].Name
   case "cleanup":return cmd=="iptables"&&args[2]=="-X"&&args[3]==rec.Firewall.Before[0].Name
   };return false
  }
  switch kind{
  case "prepare":
   phase="partial_prepare"
   f.k.crashBinary="iptables";f.k.crashOperation="-N";f.k.crashChain=rec.Firewall.After.Final[0].Name
   func(){defer func(){if recover()!="simulated interruption"{t.Fatal("expected absent stage interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint)}()
  case "persist_before","persist_after":
   phase="partial_persist"
   x,e:=control.RecordFingerprint(rec);if e!=nil{t.Fatal(e)}
   gate:=&partialPersistInterrupt{&partialRemovalGate{g:g,c:f.ctl,p:p,expected:&rec},kind=="persist_after"}
   func(){defer func(){if recover()!="partial persist interruption"{t.Fatal("expected persist interruption")}}();_,_=f.ctl.PartialRemovalObserved(ctx,g.Runner,gate,x,false)}()
  case "verify":
   phase="partial_verify"
   r.after=func(cmd string,args []string){if matches(cmd,args){r.after=nil;f.k.nativeReturnWrong6=true}}
   out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint)
   if e==nil||out.Complete||!f.k.guarded(){t.Fatal(out,e)}
   life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
   if obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,SelectManualPartialForward);e==nil||len(obs.Evidence)!=0{t.Fatal(obs,e)}
   f.k.nativeReturnWrong6=false
  default:
   switch kind{case "guard":phase="partial_guard";case "attach","detach":phase="partial_swap";case "rule":phase="partial_rules";case "release":phase="partial_release";case "cleanup":phase="partial_cleanup"}
   r.after=func(cmd string,args []string){if matches(cmd,args){hits++;panic("manual boundary")}}
   func(){defer func(){if recover()!="manual boundary"{t.Fatal("expected interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint)}()
  }
  r.after=nil
  j,x:=expandedPending(t,f,phase)
  n:=f.k.writes;raw:=files.raw
  obs,decoded:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialForward)
  got:=decoded.Pending.Forward
  boundary:="before";if phase=="partial_rules"{boundary="retained_only"}else if phase=="partial_verify"||phase=="partial_persist"||phase=="partial_release"||phase=="partial_cleanup"{boundary="after"}
  side:="before";if kind=="persist_after"||phase=="partial_release"||phase=="partial_cleanup"{side="after"}
  if got.Phase!=phase||got.JournalFingerprint!=x||got.ProofBoundary!=boundary||got.CommittedSide!=side||f.k.writes!=n{t.Fatal(got)}
  want:=prior;if side=="after"{want=a.Plan.After}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&want){t.Fatal(st,e)}
  if out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
  r.after=func(cmd string,args []string){if matches(cmd,args){hits++}}
  out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardResume,obs.Evidence,obs.Fingerprint)
  if e!=nil||!out.Complete||out.Forward==nil||!out.Forward.Committed||out.Reverse!=nil||files.raw!=raw{t.Fatal(out,e)}
  if kind!="prepare"&&kind!="verify"&&kind!="persist_before"&&kind!="persist_after"&&hits!=1{t.Fatal("repeated completed command",hits)}
  assertPartialDone(t,f,*a.Plan)
 })}
}

func TestManualPartialReverseDurableBoundaries(t *testing.T){
 ctx:=context.Background()
 for _,kind:=range []string{"rule","attach","detach","verify","release","cleanup","remove"}{t.Run(kind,func(t *testing.T){
  f,files,g,p,prior:=partialProofFixture(t,true)
  initial,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
  a:=v.Initial.Removal
  g.Runner=reverseOriginRunner{f.k,true}
  func(){defer func(){if recover()!="reverse origin"{t.Fatal("expected forward interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint)}()
  g.Runner=f.k
  origin,_:=expandedPending(t,f,"partial_rules")
  selected,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseStart)
  old,next,guard:=origin.Firewall.Before[0],origin.Firewall.After.Final[0],origin.Firewall.After.Temporary[0]
  matches:=func(cmd string,args []string)bool{
   if kind=="rule"{return cmd=="ip"&&len(args)>2&&args[0]=="-4"&&args[1]=="rule"&&args[2]=="add"}
   if len(args)<4{return false}
   switch kind{
   case "attach":return cmd==old.Binary&&args[2]=="-I"&&args[len(args)-1]==old.Name
   case "detach":return cmd==next.Binary&&args[2]=="-D"&&args[len(args)-1]==next.Name
   case "release":return cmd==guard.Binary&&args[2]=="-D"&&args[len(args)-1]==guard.Name
   case "cleanup":return cmd==next.Binary&&args[2]=="-D"&&args[3]==next.Name
   case "remove":return cmd==next.Binary&&args[2]=="-X"&&args[3]==next.Name
   };return false
  }
  r:=&abortMutationRunner{k:f.k};g.Runner=r
  hits:=0
  if kind=="verify"{
   rr:=&retirementProofRunner{k:f.k};g.Runner=rr
   rr.onRoute=func(args []string)(string,bool){if len(args)==10&&args[0]=="-6"&&args[5]=="2001:db8::10"&&args[9]!="0x0"{return args[3]+" dev ppp0",true};return "",false}
   out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,selected.Evidence,selected.Fingerprint)
   if e==nil||out.Complete||!f.k.guarded(){t.Fatal(out,e)}
   life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil{t.Fatal(life,e)}
   if obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,SelectManualPartialReverseResume);e==nil||len(obs.Evidence)!=0{t.Fatal(obs,e)}
   g.Runner=r
  }else{
   r.after=func(cmd string,args []string){if matches(cmd,args){hits++;panic("manual reverse boundary")}}
   func(){defer func(){if recover()!="manual reverse boundary"{t.Fatal("expected reverse interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,selected.Evidence,selected.Fingerprint)}()
  }
  r.after=nil
  phase:="partial_reverse_rules";switch kind{case "attach","detach":phase="partial_reverse_swap";case "verify":phase="partial_reverse_verify";case "release":phase="partial_reverse_release";case "cleanup","remove":phase="partial_reverse_cleanup"}
  j,x:=expandedPending(t,f,phase)
  n:=f.k.writes;raw:=files.raw
  obs,decoded:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialReverseResume)
  boundary:="restored";if phase=="partial_reverse_rules"||phase=="partial_reverse_swap"{boundary="retained_only"}
  if decoded.Pending.Reverse.ProofBoundary!=boundary||decoded.Pending.Reverse.JournalFingerprint!=x||f.k.writes!=n{t.Fatal(decoded.Pending.Reverse)}
  if out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseStart,selected.Evidence,selected.Fingerprint);e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
  if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
  if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
  r.after=func(cmd string,args []string){if matches(cmd,args){hits++}}
  out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialReverseResume,obs.Evidence,obs.Fingerprint)
  if e!=nil||!out.Complete||out.Reverse==nil||!out.Reverse.Restored||out.Forward!=nil||files.raw!=raw{t.Fatal(out,e)}
  want:=1;if kind=="cleanup"{want=len(next.Rules)};if kind=="verify"{want=0}
  if hits!=want{t.Fatal("unexpected repeated command",hits,want)}
  assertPartialReverseDone(t,f,prior,*a.Plan)
 })}
}

func TestManualPartialForwardOnlyCannotSelectReverse(t *testing.T){
 ctx:=context.Background()
 f,files,g,p,prior:=partialProofFixture(t,false)
 initial,v:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialInitial)
 if v.Initial.Removal.Plan.Scope.Mode!=RetirementForwardOnly{t.Fatal(v)}
 rec:=*v.Initial.Removal.Record
 r:=&abortMutationRunner{k:f.k};g.Runner=r
 r.after=func(cmd string,args []string){
  if cmd=="iptables"&&len(args)>4&&args[2]=="-I"&&args[len(args)-1]==rec.Firewall.After.Final[0].Name{panic("forward-only swap")}
 }
 func(){defer func(){if recover()!="forward-only swap"{t.Fatal("expected interruption")}}();_,_=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardStart,initial.Evidence,initial.Fingerprint)}()
 r.after=nil
 j,x:=expandedPending(t,f,"partial_swap")
 n:=f.k.writes;raw:=files.raw
 life,e:=g.InspectLifecycle(ctx,f.ctl,p);if e!=nil||life.Partial==nil||life.PendingDigest!=x||!reflect.DeepEqual(life.Partial.Inspections,[]string{"inspect_forward"}){t.Fatal(life,e)}
 for _,selection:=range []ManualPartialSelection{SelectManualPartialReverseStart,SelectManualPartialReverseResume,SelectManualPartialInitial}{
  obs,e:=g.InspectManualPartial(ctx,f.ctl,p,life,selection)
  if e==nil||len(obs.Evidence)!=0||obs.Fingerprint!=""||f.k.writes!=n{t.Fatal(obs,e)}
 }
 obs,_:=manualBoundaryEvidence(t,ctx,g,f.ctl,p,SelectManualPartialForward)
 for _,operation:=range []ManualPartialOperation{ManualPartialReverseStart,ManualPartialReverseResume}{
  out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,operation,obs.Evidence,obs.Fingerprint)
  if e==nil||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
 }
 if saved,e:=f.ctl.Journal.Load();e!=nil||!reflect.DeepEqual(saved,&j){t.Fatal(saved,e)}
 if st,e:=f.store.Load(integrationBoot);e!=nil||!reflect.DeepEqual(st,&prior){t.Fatal(st,e)}
 out,e:=executeConfirmedManualTest(ctx,g,f.ctl,p,ManualPartialForwardResume,obs.Evidence,obs.Fingerprint)
 if e!=nil||!out.Complete||out.Forward==nil||!out.Forward.Committed||out.Reverse!=nil||files.raw!=raw{t.Fatal(out,e)}
 assertPartialDone(t,f,*v.Initial.Removal.Plan)
}
