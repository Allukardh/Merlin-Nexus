package main

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "os"
 "path/filepath"
 "reflect"
 "strings"
 "syscall"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
)

// Synthetic advisory documents test the CLI boundary only. The cycle
// suite separately proves the real simulator phase and identity shapes.
func reviewFixture(t *testing.T,selection cycle.ManualPartialSelection,after bool)cycle.ManualPartialObservation{
 t.Helper()
 fp:=strings.Repeat("a",64);digest:=strings.Repeat("b",64);prior:=strings.Repeat("c",64)
 phase,side:="partial_rules","before"
 choices:=[]string{"inspect_forward","inspect_reverse_start"}
 mode:=cycle.RetirementRestorable
 if selection==cycle.SelectManualPartialReverseResume{phase="partial_reverse_rules";choices=[]string{"inspect_reverse_resume"}}
 if after{phase="partial_release";side="after";mode=cycle.RetirementForwardOnly;choices=[]string{"inspect_forward"}}
 d:=&cycle.PartialLifecycleDiagnostic{Phase:phase,Mode:mode,CommittedSide:side,JournalFingerprint:digest,StructuralComplete:true,Inspections:choices}
 life:=&cycle.LifecycleInspection{BootID:"private-boot",PendingPhase:phase,PendingDigest:digest,CommittedDigest:prior,IntentFingerprint:"private-intent",Proposal:cycle.LifecycleProposal{Action:"blocked"},Partial:d}
 retained:=routeverify.Result{Complete:true,Devices:[]routeverify.DeviceEvidence{{IP:"192.0.2.10",MAC:"02:00:00:00:00:10",Complete:true,IPv4:routeverify.Evidence{Verified:true,Source:"192.0.2.10",Target:"1.1.1.1"},IPv6:[]routeverify.Evidence{{Verified:true,Source:"2001:db8::10"}}}}}
 routes:=routeverify.PartialRemovalResult{Retained:retained}
 boundary:="retained_only"
 if after{
  boundary="after";routes.Complete=true
  routes.Removed=routeverify.RetirementResult{Complete:true,Devices:[]routeverify.RetirementEvidence{{IP:"192.0.2.20",MAC:"02:00:00:00:00:20",Complete:true,IPv4:routeverify.Evidence{Verified:true},NativeIPv6:[]routeverify.Evidence{{Verified:true}}}}}
 }
 pending:=&cycle.PartialSpecialistInspection{Choice:cycle.PartialInspectionChoice(selection),Lifecycle:life,EvidenceComplete:true}
 if selection==cycle.SelectManualPartialForward{
  pending.Forward=&cycle.PartialRemovalPendingInspection{Phase:phase,Mode:mode,JournalFingerprint:digest,CommittedSide:side,Routes:routes,ProofBoundary:boundary,EvidenceComplete:true}
 }else{
  pending.Reverse=&cycle.PartialReverseInspection{Plan:&control.PartialReversePlan{OriginFingerprint:strings.Repeat("d",64),PriorDigest:prior},Retained:retained,ProofBoundary:boundary,JournalFingerprint:digest,EvidenceComplete:true}
 }
 obs,e:=cycle.EncodeManualPartialEvidence(cycle.ManualPartialEvidence{Schema:cycle.ManualPartialSchema,Selection:selection,ProfileFingerprint:fp,Target4:"1.1.1.1",Target6:"2606:4700:4700::1111",Pending:pending})
 if e!=nil{t.Fatal(e)}
 return obs
}

func TestPartialReviewFileAndStdin(t *testing.T){
 for _,tc:=range []struct{selection cycle.ManualPartialSelection;after bool;operation cycle.ManualPartialOperation}{
  {cycle.SelectManualPartialForward,false,cycle.ManualPartialForwardResume},
  {cycle.SelectManualPartialForward,true,cycle.ManualPartialForwardResume},
  {cycle.SelectManualPartialReverseStart,false,cycle.ManualPartialReverseStart},
  {cycle.SelectManualPartialReverseResume,false,cycle.ManualPartialReverseResume},
 }{
  obs:=reviewFixture(t,tc.selection,tc.after)
  var pretty bytes.Buffer;if e:=json.Indent(&pretty,obs.Evidence,"","  ");e!=nil{t.Fatal(e)}
  path:=filepath.Join(t.TempDir(),"private-evidence.json")
  if e:=os.WriteFile(path,pretty.Bytes(),0600);e!=nil{t.Fatal(e)}
  var file,stream bytes.Buffer
  if e:=runPartialReview([]string{"--input",path,"--fingerprint",obs.Fingerprint},nil,&file);e!=nil{t.Fatal(e)}
  if e:=runPartialReview([]string{"--fingerprint",obs.Fingerprint,"--input","-"},bytes.NewReader(obs.Evidence),&stream);e!=nil{t.Fatal(e)}
  if !bytes.Equal(file.Bytes(),stream.Bytes())||file.Len()>2048{t.Fatal("nonidentical or unbounded review")}
  var v cycle.ManualPartialReview;if e:=json.Unmarshal(file.Bytes(),&v);e!=nil{t.Fatal(e)}
  if v.ApplyEnabled||!v.RecordedEvidenceOnly||!v.FreshProofRequired||v.Option.Operation!=tc.operation||v.Fingerprint!=obs.Fingerprint||v.FullScopeRouteProof!=tc.after||v.RetainedDevicesProved!=1||((v.RemovedDevicesProved==1)!=tc.after){t.Fatal(v)}
  for _,s:=range []string{"192.0.2.","02:00:00:00:00:","2001:db8:","private-boot","private-intent","1.1.1.1","2606:4700","private-evidence.json"}{if strings.Contains(file.String(),s){t.Fatal("private value leaked")}}
  unchanged,e:=os.ReadFile(path);if e!=nil||!bytes.Equal(unchanged,pretty.Bytes()){t.Fatal("input changed",e)}
  info,e:=os.Stat(path);if e!=nil||info.Mode().Perm()!=0600{t.Fatal(info,e)}
 }
}
type reviewFailReader struct{}
func(reviewFailReader)Read([]byte)(int,error){return 0,errors.New("private-reader-secret")}
type reviewFailWriter struct{}
func(reviewFailWriter)Write(p []byte)(int,error){return 0,errors.New("private-writer-secret")}
type reviewShortWriter struct{}
func(reviewShortWriter)Write(p []byte)(int,error){return len(p)-1,nil}
func TestPartialReviewRefusesUnsafeInputsWithoutDisclosure(t *testing.T){
 obs:=reviewFixture(t,cycle.SelectManualPartialForward,false)
 dir:=t.TempDir()
 good:=filepath.Join(dir,"private-ok")
 if e:=os.WriteFile(good,obs.Evidence,0600);e!=nil{t.Fatal(e)}
 public:=filepath.Join(dir,"private-public")
 if e:=os.WriteFile(public,obs.Evidence,0644);e!=nil{t.Fatal(e)}
 if e:=os.Chmod(public,0644);e!=nil{t.Fatal(e)}
 link:=filepath.Join(dir,"private-symlink");if e:=os.Symlink(good,link);e!=nil{t.Fatal(e)}
 fifo:=filepath.Join(dir,"private-fifo");if e:=syscall.Mkfifo(fifo,0600);e!=nil{t.Fatal(e)}
 empty:=filepath.Join(dir,"private-empty");if e:=os.WriteFile(empty,nil,0600);e!=nil{t.Fatal(e)}
 huge:=filepath.Join(dir,"private-huge")
 if e:=os.WriteFile(huge,[]byte("x"),0600);e!=nil{t.Fatal(e)}
 if e:=os.Truncate(huge,int64(cycle.MaxManualPartialEvidenceBytes)+1);e!=nil{t.Fatal(e)}
 refuse:=func(args []string,reader io.Reader,want error){
  t.Helper();var out bytes.Buffer
  e:=runPartialReview(args,reader,&out)
  if e==nil||out.Len()!=0||strings.Contains(e.Error(),"private-")||want!=nil&&!errors.Is(e,want){t.Fatal(e,out.String())}
 }
 for _,p:=range []string{public,link,fifo,empty,huge,dir,filepath.Join(dir,"private-missing")}{refuse([]string{"--input",p,"--fingerprint",obs.Fingerprint},nil,errPartialReviewInput)}
 args:=[]string{"--input","-","--fingerprint",obs.Fingerprint}
 for _,r:=range []io.Reader{nil,strings.NewReader(""),bytes.NewReader(make([]byte,cycle.MaxManualPartialEvidenceBytes+1)),reviewFailReader{}}{refuse(args,r,errPartialReviewInput)}
 refuse(args,strings.NewReader(`{"private-parser-secret":true}`),errPartialReviewEvidence)
 refuse(args,bytes.NewReader(append(append([]byte{},obs.Evidence...),[]byte(" {}")...)),errPartialReviewEvidence)
 refuse([]string{"--input","-","--fingerprint",strings.Repeat("f",64)},bytes.NewReader(obs.Evidence),errPartialReviewEvidence)
 for _,a:=range [][]string{nil,{"--input","-"},{"--input","-","--input",good},{"--fingerprint",obs.Fingerprint,"--fingerprint",obs.Fingerprint},{"--input","-","--fingerprint",strings.ToUpper(obs.Fingerprint)},{"--input","-","--fingerprint","private-argument"},{"--input","-","--fingerprint",obs.Fingerprint,"--apply"},{"--operation","private-choice","--fingerprint",obs.Fingerprint}}{refuse(a,reviewFailReader{},nil)}
 for _,w:=range []io.Writer{nil,reviewFailWriter{},reviewShortWriter{}}{
  e:=runPartialReview(args,bytes.NewReader(obs.Evidence),w)
  if e==nil||strings.Contains(e.Error(),"private-"){t.Fatal(e)}
 }
 unchanged,e:=os.ReadFile(good);if e!=nil||!reflect.DeepEqual(unchanged,[]byte(obs.Evidence)){t.Fatal(e)}
}

func TestPartialReviewRoutingDoesNotExposeWriters(t *testing.T){
 if e:=run([]string{"partial-review"});e==nil||e.Error()!=partialReviewUsage{t.Fatal(e)}
 for _,args:=range [][]string{{"partial-apply"},{"partial-execute"},{"partial-recover"},{"worker"},{"apply"},{"partial-review","--apply"}}{
  if e:=run(args);e==nil{t.Fatal("unexpected command accepted",args)}
 }
}

func TestPartialReviewAcceptsPrivateExport(t *testing.T){
 obs:=reviewFixture(t,cycle.SelectManualPartialForward,true)
 dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
 result,e:=cycle.ExportManualPartialEvidence(dir,"review.json",obs)
 if e!=nil||!result.Published||!result.Durable||result.ApplyEnabled{t.Fatal(result,e)}
 var out bytes.Buffer
 if e=runPartialReview([]string{"--input",filepath.Join(dir,"review.json"),"--fingerprint",result.Fingerprint},nil,&out);e!=nil{t.Fatal(e)}
 var review cycle.ManualPartialReview
 if e=json.Unmarshal(out.Bytes(),&review);e!=nil||review.ApplyEnabled||!review.RecordedEvidenceOnly||!review.FreshProofRequired||review.Fingerprint!=result.Fingerprint||review.CanonicalBytes!=result.CanonicalBytes||!review.FullScopeRouteProof{t.Fatal(review,e)}
}
