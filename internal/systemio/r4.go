package systemio

import (
 "context"
 "os"
 "path/filepath"
 "slices"
)

// R4Runner accepts only passive baseline observations. It is not wired to
// the CLI or existing measurement commands.
type R4Runner struct{}

func r4Interface(s string)bool{return s=="ppp0"||diagnosticWGC(s)}
func r4Allowed(name string,a []string)bool{
 switch name{
 case "cat":return slices.Equal(a,[]string{"/proc/sys/kernel/random/boot_id"})
 case "wg":
  if slices.Equal(a,[]string{"show","all","fwmark"}){return true}
  return len(a)==3&&a[0]=="show"&&diagnosticWGC(a[1])&&(a[2]=="public-key"||a[2]=="peers"||a[2]=="endpoints"||a[2]=="allowed-ips")
 case "iptables","ip6tables":
  return len(a)==3&&a[0]=="-t"&&a[2]=="-S"&&(a[1]=="mangle"||name=="ip6tables"&&(a[1]=="filter"||a[1]=="raw"))
 case "ip":
  if len(a)==3{return (a[0]=="-4"||a[0]=="-6")&&a[1]=="rule"&&a[2]=="show"}
  if len(a)!=5{return false}
  if a[1]=="route"&&a[2]=="show"&&a[3]=="table"{return (a[0]=="-4"||a[0]=="-6")&&a[4]=="main"||a[0]=="-6"&&diagnosticWGC(a[4])}
  return a[0]=="-6"&&a[1]=="addr"&&a[2]=="show"&&a[3]=="dev"&&r4Interface(a[4])
 }
 return false
}
func(R4Runner)Run(ctx context.Context,name string,args ...string)(string,error){
 if !r4Allowed(name,args){return "",errDiagnosticRefused}
 if e:=ctx.Err();e!=nil{return "",e}
 for _,dir:=range []string{"/bin","/usr/bin","/sbin","/usr/sbin"}{
  path:=filepath.Join(dir,name)
  if info,e:=os.Stat(path);e==nil&&info.Mode().IsRegular()&&info.Mode().Perm()&0111!=0{return runDiagnosticCommand(ctx,path,args...)}
 }
 return "",errDiagnosticUnavailable
}
