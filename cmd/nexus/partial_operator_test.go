package main

import (
 "bytes"
 "encoding/json"
 "io"
 "os"
 "path/filepath"
 "strings"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/cycle"
)

func TestPartialOperatorOptionsAndPreparation(t *testing.T){
 for _,tc:=range []struct{selection cycle.ManualPartialSelection;after bool;op cycle.ManualPartialOperation;count int}{
  {cycle.SelectManualPartialForward,false,cycle.ManualPartialForwardResume,2},
  {cycle.SelectManualPartialForward,true,cycle.ManualPartialForwardResume,1},
  {cycle.SelectManualPartialReverseStart,false,cycle.ManualPartialReverseStart,2},
  {cycle.SelectManualPartialReverseResume,false,cycle.ManualPartialReverseResume,1},
 }{
  obs:=reviewFixture(t,tc.selection,tc.after)
  dir:=t.TempDir();if e:=os.Chmod(dir,0700);e!=nil{t.Fatal(e)}
  saved,e:=cycle.ExportManualPartialEvidence(dir,"selected.json",obs);if e!=nil||!saved.Durable{t.Fatal(saved,e)}
  file:=filepath.Join(dir,"selected.json")
  var a,b bytes.Buffer
  if e=runPartialOptions([]string{"--input",file,"--fingerprint",saved.Fingerprint},nil,&a);e!=nil{t.Fatal(e)}
  if e=runPartialOptions([]string{"--fingerprint",saved.Fingerprint,"--input","-"},bytes.NewReader(obs.Evidence),&b);e!=nil||!bytes.Equal(a.Bytes(),b.Bytes()){t.Fatal(e)}
  var opts cycle.ManualPartialOptionsReview
  if e=json.Unmarshal(a.Bytes(),&opts);e!=nil||opts.ApplyEnabled||!opts.RecordedEvidenceOnly||!opts.FreshProofRequired||!opts.OtherOptionsRequireInspection||opts.Selected.Operation!=tc.op||opts.Selected.Selection!=tc.selection||len(opts.Availability.Options)!=tc.count||opts.Availability.ApplyEnabled||opts.Fingerprint!=obs.Fingerprint{t.Fatal(opts,e)}
  a.Reset();b.Reset()
  args:=[]string{"--input",file,"--fingerprint",saved.Fingerprint,"--operation",string(tc.op),"--ack-fresh-proof-required","--ack-native-selection-unchanged"}
  if e=runPartialPrepare(args,nil,&a);e!=nil{t.Fatal(e)}
  if e=runPartialPrepare([]string{"--ack-native-selection-unchanged","--operation",string(tc.op),"--fingerprint",obs.Fingerprint,"--ack-fresh-proof-required","--input","-"},bytes.NewReader(obs.Evidence),&b);e!=nil||!bytes.Equal(a.Bytes(),b.Bytes()){t.Fatal(e)}
  var prepared cycle.ManualPartialPreparedConfirmation
  if e=json.Unmarshal(a.Bytes(),&prepared);e!=nil||prepared.ApplyEnabled||!prepared.FreshProofRequired||!prepared.RecordedEvidenceOnly||prepared.FullScopeRouteProof!=tc.after||prepared.Selected!=opts.Selected||prepared.ProofBoundary!=opts.SelectedProofBoundary{t.Fatal(prepared,e)}
  if e=cycle.ValidateManualPartialConfirmation(obs.Evidence,obs.Fingerprint,prepared.Confirmation);e!=nil{t.Fatal(e)}
  for _,output:=range []string{a.String(),b.String()}{
   if len(output)>2048{t.Fatal("unbounded output")}
   for _,private:=range []string{"192.0.2.","02:00:00:00:00:","2001:db8:","private-boot","private-intent","selected.json","1.1.1.1"}{if strings.Contains(output,private){t.Fatal("private data leaked")}}
  }
  unchanged,e:=os.ReadFile(file);if e!=nil||!bytes.Equal(unchanged,obs.Evidence){t.Fatal("evidence changed",e)}
 }
}

func TestPartialOperatorRefusal(t *testing.T){
 obs:=reviewFixture(t,cycle.SelectManualPartialForward,false)
 good:=[]string{"--input","-","--fingerprint",obs.Fingerprint,"--operation",string(cycle.ManualPartialForwardResume),"--ack-fresh-proof-required","--ack-native-selection-unchanged"}
 refuse:=func(args []string,r io.Reader){
  t.Helper();var out bytes.Buffer
  e:=runPartialPrepare(args,r,&out)
  if e==nil||out.Len()!=0||strings.Contains(e.Error(),"private-secret"){t.Fatal(e,out.String())}
 }
 // Wrong alternate operation is structurally available but not the
 // selected proof. It must never produce a confirmation.
 for _,tc:=range []struct{i int;value string}{
  {5,string(cycle.ManualPartialReverseStart)},{5,"private-secret"},{5,"inspect_forward"},{3,strings.Repeat("f",64)},
  {3,strings.ToUpper(obs.Fingerprint)},{6,"--ack-native-selection-unchanged"},{7,"--apply"},{7,"--ack-fresh-proof-required"},
 }{args:=append([]string{},good...);args[tc.i]=tc.value;refuse(args,bytes.NewReader(obs.Evidence))}
 refuse(good[:7],reviewFailReader{})
 refuse(append(append([]string{},good...),"--apply"),reviewFailReader{})
 refuse(good,strings.NewReader("{private-secret"))
 refuse(good,reviewFailReader{})
 refuse(good,bytes.NewReader(make([]byte,cycle.MaxManualPartialEvidenceBytes+1)))
 for _,w:=range []io.Writer{nil,reviewFailWriter{},reviewShortWriter{}}{
  if e:=runPartialPrepare(good,bytes.NewReader(obs.Evidence),w);e==nil||strings.Contains(e.Error(),"private-secret"){t.Fatal(e)}
 }
 var out bytes.Buffer
 if e:=runPartialOptions([]string{"--input","-","--fingerprint",strings.Repeat("f",64)},bytes.NewReader(obs.Evidence),&out);e==nil||out.Len()!=0{t.Fatal(e)}
 if e:=runPartialOptions([]string{"--input","-","--fingerprint",obs.Fingerprint,"--apply"},reviewFailReader{},&out);e==nil||out.Len()!=0{t.Fatal(e)}
 for _,args:=range [][]string{{"partial-options"},{"partial-prepare-confirmation"},{"partial-execute"},{"partial-apply"},{"partial-confirm"},{"partial-export"},{"partial-capture"}}{if e:=run(args);e==nil{t.Fatal("unexpected command",args)}}
}
