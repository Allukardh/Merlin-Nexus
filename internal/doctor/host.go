package doctor

import (
 "os"
 "path/filepath"
 "runtime"
 "syscall"
 "time"
)

// Passive host metadata, not proof that a command or filesystem operation
// works. No subprocess, shell, probe, lock, file creation or writes.
type HostTool struct {
 Name string `json:"name"`
 ExecutableFound bool `json:"executable_found"`
}
type HostFilesystem struct {
 Role string `json:"role"`
 Observed bool `json:"observed"`
 Type string `json:"type"`
 ReadOnly bool `json:"read_only"`
}
type HostReport struct {
 Schema int `json:"schema"`
 OS string `json:"os"`
 BinaryArchitecture string `json:"binary_architecture"`
 KernelArchitecture string `json:"kernel_architecture"`
 CPUCount int `json:"cpu_count"`
 ExpectedARM64 bool `json:"expected_arm64"`
 NativeTools []HostTool `json:"native_tools"`
 Filesystems []HostFilesystem `json:"filesystems"`
 ProcDescriptorDirectoryObserved bool `json:"proc_descriptor_directory_observed"`
 AllMetadataObserved bool `json:"all_metadata_observed"`
 FilesystemWriteSemanticsTested bool `json:"filesystem_write_semantics_tested"`
 NativeToolBehaviorTested bool `json:"native_tool_behavior_tested"`
 ApplyEnabled bool `json:"apply_enabled"`
}
var hostTools=[]string{"ip","wg","nvram","iptables","ip6tables","cru","ping","ping6"}
var hostToolDirs=[]string{"/bin","/usr/bin","/sbin","/usr/sbin"}
type hostFS struct{role,path string}
var hostFilesystems=[]hostFS{{"proc","/proc"},{"runtime","/tmp"},{"persistent","/jffs"}}

func hostArch(machine string)string{
 switch machine{case "aarch64","arm64":return "arm64";case "x86_64","amd64":return "amd64";case "armv7l","armv6l":return "arm";case "":return "unknown";default:return "other"}
}
func hostFSType(magic int64)string{
 switch magic{case 0x9fa0:return "proc";case 0x1021994:return "tmpfs";case 0x72b6:return "jffs2";case 0x24051905:return "ubifs";case 0xef53:return "ext_family";case 0x794c7630:return "overlay";case 0x858458f6:return "ramfs";case 0x73717368:return "squashfs";default:return "other"}
}
func hostSurvey(goos,goarch,machine string,cpus int,stat func(string)(os.FileInfo,error),statfs func(string,*syscall.Statfs_t)error)HostReport{
 out:=HostReport{Schema:1,OS:"other",BinaryArchitecture:"other",KernelArchitecture:hostArch(machine),CPUCount:cpus,AllMetadataObserved:machine!=""&&cpus>0}
 if goos=="linux"{out.OS="linux"}
 switch goarch{case "arm64","amd64","arm":out.BinaryArchitecture=goarch}
 out.ExpectedARM64=out.OS=="linux"&&out.BinaryArchitecture=="arm64"&&out.KernelArchitecture=="arm64"
 for _,name:=range hostTools{
  found:=false
  for _,dir:=range hostToolDirs{
   fi,e:=stat(filepath.Join(dir,name));if e==nil&&fi.Mode().IsRegular()&&fi.Mode().Perm()&0111!=0{found=true;break}
  }
  out.NativeTools=append(out.NativeTools,HostTool{Name:name,ExecutableFound:found})
  if !found{out.AllMetadataObserved=false}
 }
 for _,spec:=range hostFilesystems{
  var s syscall.Statfs_t
  f:=HostFilesystem{Role:spec.role,Type:"unknown"}
  if e:=statfs(spec.path,&s);e==nil{
   f.Observed=true;f.Type=hostFSType(int64(s.Type));f.ReadOnly=s.Flags&1!=0
  }else{out.AllMetadataObserved=false}
  out.Filesystems=append(out.Filesystems,f)
 }
 fi,e:=stat("/proc/self/fd")
 out.ProcDescriptorDirectoryObserved=e==nil&&fi.IsDir()
 if !out.ProcDescriptorDirectoryObserved{out.AllMetadataObserved=false}
 return out
}

func ReadHost()HostReport{
 var u syscall.Utsname
 machine:=""
 if syscall.Uname(&u)==nil{
  var b []byte
  for _,c:=range u.Machine{if c==0{break};b=append(b,byte(c))}
  machine=string(b)
 }
 return hostSurvey(runtime.GOOS,runtime.GOARCH,machine,runtime.NumCPU(),os.Stat,syscall.Statfs)
}

// Linux rusage is cumulative for the current process lifetime, and
// waited-for child processes. Child peak RSS is not aggregate memory.
type ProcessUsage struct {
 Observed bool `json:"observed"`
 UserCPUUs int64 `json:"user_cpu_us"`
 SystemCPUUs int64 `json:"system_cpu_us"`
 PeakRSSKiB int64 `json:"peak_rss_kib"`
}
type DiagnosticUsage struct {
 ElapsedUs int64 `json:"elapsed_us"`
 Self ProcessUsage `json:"self"`
 WaitedChildren ProcessUsage `json:"waited_children"`
 CumulativeCPUAndPeakRSS bool `json:"cumulative_cpu_and_peak_rss"`
}
func processUsage(who int)ProcessUsage{
 var r syscall.Rusage
 if syscall.Getrusage(who,&r)!=nil{return ProcessUsage{}}
 return ProcessUsage{Observed:true,UserCPUUs:int64(r.Utime.Sec)*1000000+int64(r.Utime.Usec),SystemCPUUs:int64(r.Stime.Sec)*1000000+int64(r.Stime.Usec),PeakRSSKiB:int64(r.Maxrss)}
}
func MeasureDiagnostic(start time.Time)DiagnosticUsage{
 return DiagnosticUsage{ElapsedUs:time.Since(start).Microseconds(),Self:processUsage(syscall.RUSAGE_SELF),WaitedChildren:processUsage(syscall.RUSAGE_CHILDREN),CumulativeCPUAndPeakRSS:true}
}
