package systemio

import (
 "bytes"
 "context"
 "errors"
 "net/netip"
 "os"
 "os/exec"
 "path/filepath"
 "regexp"
 "slices"
 "strconv"
 "strings"
 "time"
)

const diagnosticOutputLimit=2<<20
const diagnosticCommandTimeout=5*time.Second
var errDiagnosticRefused=errors.New("native diagnostic command outside read-only scope")
var errDiagnosticUnavailable=errors.New("native diagnostic command unavailable")
var errDiagnosticOutput=errors.New("native diagnostic output exceeds limit")
var errDiagnosticFailed=errors.New("native diagnostic command failed")
var diagnosticInterface=regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$`)

func diagnosticWGC(s string)bool{return len(s)==4&&strings.HasPrefix(s,"wgc")&&s[3]>='1'&&s[3]<='5'}
func diagnosticAddress(s,family string)bool{
 a,e:=netip.ParseAddr(s)
 return e==nil&&a.Zone()==""&&!a.Is4In6()&&a.Is4()==(family=="-4")&&a.String()==s
}

// Exact grammar for the existing doctor and discovery calls, rather
// than a general-purpose read-only shell or an active-probe capability.
func diagnosticAllowed(name string,a []string)bool{
 switch name{
 case "nvram":return slices.Equal(a,[]string{"get","dhcp_staticlist"})
 case "wg":return slices.Equal(a,[]string{"show","interfaces"})||len(a)==3&&a[0]=="show"&&diagnosticWGC(a[1])&&a[2]=="latest-handshakes"
 case "cru":return slices.Equal(a,[]string{"l"})
 case "iptables","ip6tables":return len(a)==3&&a[0]=="-t"&&a[2]=="-S"&&(a[1]=="filter"||name=="ip6tables"&&a[1]=="mangle")
 case "ip":
  if slices.Equal(a,[]string{"link","show"}){return true}
  if len(a)<3||(a[0]!="-4"&&a[0]!="-6"){return false}
  switch{
  case len(a)==3&&a[1]=="rule"&&a[2]=="show":return true
  case len(a)==5&&a[1]=="route"&&a[2]=="show"&&a[3]=="table":return a[4]=="main"||diagnosticWGC(a[4])
  case len(a)==5&&a[0]=="-6"&&a[1]=="neigh"&&a[2]=="show"&&a[3]=="dev":return diagnosticInterface.MatchString(a[4])
  case (len(a)==8&&a[0]=="-4"||len(a)==10&&a[0]=="-6")&&a[1]=="route"&&a[2]=="get"&&a[4]=="from"&&a[6]=="iif":
   if !diagnosticAddress(a[3],a[0])||!diagnosticAddress(a[5],a[0])||!diagnosticInterface.MatchString(a[7]){return false}
   if a[0]=="-4"{return true}
   if a[8]!="mark"||!strings.HasPrefix(a[9],"0x"){return false}
   mark,e:=strconv.ParseUint(a[9][2:],16,32);return e==nil&&"0x"+strconv.FormatUint(mark,16)==a[9]
  }
 }
 return false
}

// DiagnosticRunner is independent of the probe-capable FirmwareRunner.
// A future accidental call to ping, arbitrary NVRAM key, shell, or a
// mutation command is refused before executable lookup or subprocess use.
type DiagnosticRunner struct{}
func(DiagnosticRunner)Run(ctx context.Context,name string,args ...string)(string,error){
 if !diagnosticAllowed(name,args){return "",errDiagnosticRefused}
 if e:=ctx.Err();e!=nil{return "",e}
 for _,dir:=range []string{"/bin","/usr/bin","/sbin","/usr/sbin"}{
  path:=filepath.Join(dir,name)
  if info,e:=os.Stat(path);e==nil&&info.Mode().IsRegular()&&info.Mode().Perm()&0111!=0{
   return runDiagnosticCommand(ctx,path,args...)
  }
 }
 return "",errDiagnosticUnavailable
}

type diagnosticCapture struct{
 data bytes.Buffer
 exceeded bool
 cancel context.CancelFunc
}
func(w *diagnosticCapture)Write(p []byte)(int,error){
 remaining:=diagnosticOutputLimit-w.data.Len()
 if len(p)>remaining{
  w.exceeded=true
  w.cancel()
  // Discard overflowing data and never expose a truncated observation.
  return len(p),nil
 }
 if !w.exceeded{_,_=w.data.Write(p)}
 return len(p),nil
}
func runDiagnosticCommand(ctx context.Context,path string,args ...string)(string,error){
 ctx,cancel:=context.WithTimeout(ctx,diagnosticCommandTimeout)
 defer cancel()
 capture:=&diagnosticCapture{cancel:cancel}
 cmd:=exec.CommandContext(ctx,path,args...)
 // Same comparable writer for stdout/stderr: os/exec serializes writes.
 cmd.Stdout=capture;cmd.Stderr=capture
 cmd.WaitDelay=time.Second
 e:=cmd.Run()
 if capture.exceeded{return "",errDiagnosticOutput}
 if x:=ctx.Err();x!=nil{return "",x}
 if e!=nil{return "",errDiagnosticFailed}
 return capture.data.String(),nil
}
