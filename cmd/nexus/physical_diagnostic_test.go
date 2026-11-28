package main

import (
 "bytes"
 "encoding/json"
 "strings"
 "testing"
)

func TestPhysicalDiagnosticHostOutput(t *testing.T){
 var out bytes.Buffer
 // CI may not be arm64 or Merlin: a nonzero result is expected when
 // metadata or architecture is incomplete, but output must remain useful.
 e:=runHostCheck(nil,&out)
 var v hostCheckOutput
 if x:=json.Unmarshal(out.Bytes(),&v);x!=nil{t.Fatal(e,x,out.String())}
 if out.Len()>2048||v.Host.Schema!=1||v.Host.ApplyEnabled||v.Host.FilesystemWriteSemanticsTested||v.Host.NativeToolBehaviorTested||!v.Usage.CumulativeCPUAndPeakRSS||len(v.Host.NativeTools)!=8||len(v.Host.Filesystems)!=3{t.Fatal(v)}
 expected:=v.Host.ExpectedARM64&&v.Host.AllMetadataObserved&&v.Usage.Self.Observed
 if (e==nil)!=expected{t.Fatal(e,v)}
 for _,s:=range []string{"/proc/","/sbin/","/jffs","boot_id","mac","nvram get"}{if strings.Contains(out.String(),s){t.Fatal("unexpected raw diagnostic",s)}}
}
func TestPhysicalDiagnosticRejectsArgumentsAndWriters(t *testing.T){
 for _,args:=range [][]string{{"host-check","--apply"},{"doctor-summary","--apply"},{"host-check","--path","/private"},{"doctor-summary","--profile","balanced"},{"host-write-test"},{"install"},{"apply"},{"worker"}}{
  if e:=run(args);e==nil{t.Fatal("unexpected command",args)}
 }
 var out bytes.Buffer
 if e:=runHostCheck([]string{"private"},&out);e==nil||out.Len()!=0||strings.Contains(e.Error(),"private"){t.Fatal(e,out.String())}
 if e:=runDoctorSummary([]string{"private"},&out);e==nil||out.Len()!=0||strings.Contains(e.Error(),"private"){t.Fatal(e,out.String())}
}
