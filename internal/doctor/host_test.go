package doctor

import (
 "encoding/json"
 "os"
 "strings"
 "syscall"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
)

type hostFakeInfo struct{mode os.FileMode}
func(hostFakeInfo)Name()string{return "private-host-name"}
func(hostFakeInfo)Size()int64{return 1}
func(f hostFakeInfo)Mode()os.FileMode{return f.mode}
func(hostFakeInfo)ModTime()time.Time{return time.Time{}}
func(f hostFakeInfo)IsDir()bool{return f.mode.IsDir()}
func(hostFakeInfo)Sys()any{return nil}

func TestHostSurveyMetadataNotCapabilityProof(t *testing.T){
 stat:=func(path string)(os.FileInfo,error){
  if path=="/proc/self/fd"{return hostFakeInfo{os.ModeDir|0700},nil}
  if strings.HasPrefix(path,"/sbin/"){return hostFakeInfo{0755},nil}
  return nil,os.ErrNotExist
 }
 fs:=func(path string,s *syscall.Statfs_t)error{
  switch path{case "/proc":s.Type=0x9fa0;case "/tmp":s.Type=0x1021994;case "/jffs":s.Type=0x72b6;s.Flags=1;default:t.Fatal("unexpected path")}
  return nil
 }
 r:=hostSurvey("linux","arm64","aarch64",4,stat,fs)
 if !r.ExpectedARM64||!r.AllMetadataObserved||!r.ProcDescriptorDirectoryObserved||r.FilesystemWriteSemanticsTested||r.NativeToolBehaviorTested||r.ApplyEnabled||len(r.NativeTools)!=8||len(r.Filesystems)!=3||r.Filesystems[1].Type!="tmpfs"||!r.Filesystems[2].ReadOnly{t.Fatal(r)}
 for _,v:=range r.NativeTools{if !v.ExecutableFound{t.Fatal(v)}}
 b,e:=json.Marshal(r);if e!=nil||strings.Contains(string(b),"private-host-name")||strings.Contains(string(b),"/sbin"){t.Fatal(string(b),e)}
}
func TestHostSurveyIncompleteAndUnknown(t *testing.T){
 stat:=func(path string)(os.FileInfo,error){
  if path=="/bin/ip"{return hostFakeInfo{0644},nil}
  return nil,os.ErrNotExist
 }
 fs:=func(path string,s *syscall.Statfs_t)error{
  if path=="/tmp"{s.Type=123;return nil}
  return os.ErrNotExist
 }
 r:=hostSurvey("linux","amd64","private-kernel-machine",2,stat,fs)
 if r.ExpectedARM64||r.AllMetadataObserved||r.ProcDescriptorDirectoryObserved||r.ApplyEnabled||r.KernelArchitecture!="other"||r.Filesystems[1].Type!="other"||!r.Filesystems[1].Observed||r.Filesystems[0].Observed||r.NativeTools[0].ExecutableFound{t.Fatal(r)}
 b,e:=json.Marshal(r);if e!=nil||strings.Contains(string(b),"private-kernel-machine"){t.Fatal(string(b),e)}
}

func TestDiagnosticSummaryPrivacyAndPendingRefusal(t *testing.T){
 r:=Report{BootID:"private-boot",State:"verified_file_shape",Journal:"partial_rules",JournalFingerprint:"private-hash",PartialMode:"restorable",PartialDirection:"forward",ChecksPassed:true,Issues:[]string{"private-IP 192.0.2.1 private hook"},Discovery:discovery.Snapshot{ObservationComplete:true,IntentFingerprint:"private-intent",Rules4:"private-rules",WAN4:discovery.Routes{ReadOK:true,Coverage:true,Interface:"private-interface"}},Native:preflight.Report{Ready:true},Drift:&drift.Report{Classification:"private-drift"},Forwarding:&routeverify.Result{Complete:true}}
 v:=Summarize(r)
 if v.ChecksPassed||v.ApplyEnabled||v.PacketDeliveryVerified||v.Journal!="pending"||v.PartialMode!="restorable"||v.PartialDirection!="forward"||v.Drift!="not_intact"||v.Forwarding!="simulation_complete"||v.IssueCount!=1||!v.WAN4Coverage||v.WAN6Coverage{t.Fatal(v)}
 b,e:=json.Marshal(v);if e!=nil||strings.Contains(string(b),"private-")||strings.Contains(string(b),"192.0.2.1"){t.Fatal(string(b),e)}
 r.Journal="absent";r.State="absent";r.Drift=nil;r.Forwarding=nil;r.Issues=nil
 v=Summarize(r)
 if !v.ChecksPassed||v.PartialMode!=""||v.PartialDirection!=""||v.ApplyEnabled||v.PacketDeliveryVerified{t.Fatal(v)}
 r.State="private-state";r.Journal="private-journal";r.ApplyEnabled=true
 v=Summarize(r);if v.ChecksPassed||v.State!="unknown"||v.Journal!="pending"||v.ApplyEnabled{t.Fatal(v)}
 b,e=json.Marshal(v);if e!=nil||strings.Contains(string(b),"private-"){t.Fatal(string(b),e)}
}
func TestDiagnosticUsageObserved(t *testing.T){
 start:=time.Now();v:=MeasureDiagnostic(start)
 if v.ElapsedUs<0||!v.Self.Observed||!v.CumulativeCPUAndPeakRSS||v.Self.PeakRSSKiB<0||v.Self.UserCPUUs<0||v.Self.SystemCPUUs<0{t.Fatal(v)}
}
