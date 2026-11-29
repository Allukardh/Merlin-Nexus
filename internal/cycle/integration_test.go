package cycle

import(
 "context"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "sort"
 "strconv"
 "strings"
 "testing"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/health"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
const integrationBoot="12345678-1234-1234-1234-123456789abc"
type integrationFiles struct{}
func(integrationFiles)ReadFile(p string)([]byte,error){
 switch p{
 case "/proc/sys/kernel/random/boot_id":return []byte(integrationBoot+"\n"),nil
 case inventory.VPNDirectorPrimary:return []byte("<1>Online>192.0.2.10>>WGC1<1>Other>192.0.2.11>>WGC1"),nil
 default:return nil,os.ErrNotExist
 }
}
type fixtureTable struct{parent string;chains map[string][][]string}
type fullKernel struct{
 t *testing.T
 now int64
 lost,offline,fail6 bool
 thirdTunnel bool
 extraHosts bool
 allTunnelsLost bool
 nativeReturnWrong6 bool
 tables map[string]*fixtureTable
 rules map[string]map[int][]string
 writes int
 crashChain string
 crashOperation string
 crashBinary string
 crashJump string
 crashRule6 bool
 crashDelete6 bool
 priorRouteWrong6 bool
 nativeBase map[string]string
}
func newFull(t *testing.T)*fullKernel{
 k:=&fullKernel{t:t,tables:map[string]*fixtureTable{},rules:map[string]map[int][]string{"-4":{},"-6":{}}}
 for _,v:=range []struct{key,parent string}{{"iptables/filter","FORWARD"},{"ip6tables/filter","FORWARD"},{"ip6tables/mangle","PREROUTING"}}{
  k.tables[v.key]=&fixtureTable{parent:v.parent,chains:map[string][][]string{v.parent:{{"-j","NATIVE"}},"NATIVE":nil}}
 }
 return k
}
func(k *fullKernel)guarded()bool{
 for _,v:=range []struct{key,name string}{{"iptables/filter","NX4TX"},{"ip6tables/filter","NX6TX"}}{
  table:=k.tables[v.key];found:=false
  for i,row:=range table.chains[table.parent]{if i<=1&&strings.Join(row," ")=="-j "+v.name{found=true}}
  if !found{return false}
 }
 return true
}
func (k *fullKernel)firewall(bin string,a []string)(string,error){
 if len(a)<3||a[0]!="-t"{return "",errors.New("invalid table command")}
 f:=k.tables[bin+"/"+a[1]];if f==nil{return "",errors.New("unknown table")};a=a[2:]
 if a[0]=="-S"{
  var out strings.Builder
  out.WriteString("-P ");out.WriteString(f.parent);out.WriteString(" ACCEPT\n")
  keys:=make([]string,0,len(f.chains))
  for key:=range f.chains{keys=append(keys,key)};sort.Strings(keys)
  for _,key:=range keys{if key!=f.parent{out.WriteString("-N ");out.WriteString(key);out.WriteByte('\n')}}
  for _,key:=range keys{for _,row:=range f.chains[key]{
   out.WriteString("-A ");out.WriteString(key);out.WriteByte(' ')
   for i,arg:=range row{if i>0{out.WriteByte(' ')};out.WriteString(arg)}
   out.WriteByte('\n')
  }}
  return out.String(),nil
 }
 k.writes++
 if len(a)<2{return "",errors.New("missing chain")}
 n:=a[1];rows,exists:=f.chains[n]
 if k.crashChain==n&&k.crashOperation==a[0]&&(k.crashBinary==""||k.crashBinary==bin)&&(k.crashJump==""||(len(a)>3&&a[len(a)-1]==k.crashJump)){k.crashChain="";panic("simulated interruption")}
 switch a[0]{
 case "-N":
  if exists{return "",errors.New("chain exists")};f.chains[n]=nil
 case "-A":
  if !exists{return "",errors.New("missing chain")};f.chains[n]=append(rows,append([]string(nil),a[2:]...))
 case "-I":
  if !exists||len(a)<5||a[2]!="1"{return "",errors.New("invalid insert")}
  f.chains[n]=append([][]string{append([]string(nil),a[3:]...)},rows...)
 case "-D":
  for i,row:=range rows{if strings.Join(row," ")==strings.Join(a[2:]," "){f.chains[n]=append(rows[:i],rows[i+1:]...);return "",nil}}
  return "",errors.New("exact deletion absent")
 case "-X":
  if !exists||len(rows)!=0{return "",errors.New("nonempty chain")};delete(f.chains,n)
 default:return "",fmt.Errorf("unexpected firewall operation %v",a)
 }
 return "",nil
}
func(k *fullKernel)ip(a []string)(string,error){
 if len(a)<3{return "",errors.New("short ip command")}
 family:=a[0];rules:=k.rules[family];if rules==nil{return "",errors.New("unknown family")}
 if a[1]=="rule"{
  if a[2]=="show"{
   var ns []int;for n:=range rules{ns=append(ns,n)};sort.Ints(ns)
   out:="0: from all lookup local\n"
   for _,n:=range ns{out+=fmt.Sprintf("%d: %s\n",n,strings.Join(rules[n]," "))}
   if family=="-4"{
    if k.nativeBase==nil{out+="11210: from 192.0.2.10 lookup wgc1\n11211: from 192.0.2.11 lookup wgc1\n"}else{
     keys:=[]string{};for ip:=range k.nativeBase{keys=append(keys,ip)};sort.Strings(keys)
     for i,ip:=range keys{out+=fmt.Sprintf("%d: from %s lookup %s\n",11210+i,ip,k.nativeBase[ip])}
    }
   }
   return out+"32766: from all lookup main",nil
  }
  k.writes++
  if !k.guarded(){k.t.Fatal("rule mutation without both temporary guards")}
  if len(a)<9||a[3]!="pref"{return "",errors.New("invalid rule")}
  n,e:=strconv.Atoi(a[4]);if e!=nil{return "",e}
  switch a[2]{
  case "add":
   if family=="-6"&&k.crashRule6{k.crashRule6=false;panic("simulated interruption")}
   if family=="-6"&&k.fail6{k.fail6=false;return "",errors.New("injected IPv6 write failure")}
   if _,ok:=rules[n];ok{return "",errors.New("priority occupied")};rules[n]=append([]string(nil),a[5:]...)
  case "del":
   if family=="-6"&&k.crashDelete6{k.crashDelete6=false;panic("simulated interruption")}
   if strings.Join(rules[n]," ")!=strings.Join(a[5:]," "){return "",errors.New("unknown exact rule")};delete(rules,n)
  default:return "",errors.New("unexpected policy operation")
  }
  return "",nil
 }
 if a[1]=="neigh"&&a[2]=="show"{
  out:="2001:db8::10 dev br0 lladdr 02:00:00:00:00:10 REACHABLE"
  if !k.offline{out+="\n2001:db8::11 dev br0 lladdr 02:00:00:00:00:11 STALE"}
  if k.extraHosts{out+="\n2001:db8::12 dev br0 lladdr 02:00:00:00:00:12 STALE\n2001:db8::13 dev br0 lladdr 02:00:00:00:00:13 REACHABLE"}
  return out,nil
 }
 if a[1]=="route"&&a[2]=="show"&&len(a)==5{
  table:=a[4]
  if table=="main"{
   local:="192.0.2.0/24";if family=="-6"{local="2001:db8::/64"}
   return "default dev ppp0\n"+local+" dev br0 proto kernel",nil
  }
  if k.allTunnelsLost||table=="wgc1"&&k.lost{return "",errors.New("missing tunnel table")}
  if table=="wgc1"||table=="wgc2"||(k.thirdTunnel&&table=="wgc3"){return "default dev "+table,nil}
 }
 if a[1]=="route"&&a[2]=="get"{
  if len(a)==6&&a[4]=="oif"{return a[3]+" dev "+a[5],nil}
  if len(a)<8||a[4]!="from"||a[6]!="iif"{return "",errors.New("unexpected lookup")}
  table:="wgc1"
  if family=="-4"{
   if k.nativeBase!=nil{table="main";if v:=k.nativeBase[a[5]];v!=""{table=v}}
   for _,row:=range rules{if row[1]==a[5]{table=row[len(row)-1]}}
  }else{
   table="main"
   if len(a)!=10||a[8]!="mark"{return "",errors.New("missing IPv6 mark")}
   if a[9]!="0x0"&&k.priorRouteWrong6{return a[3]+" dev ppp0",nil}
   if a[9]=="0x0"&&k.nativeReturnWrong6{return a[3]+" dev wgc1 table wgc1",nil}
   for _,row:=range rules{if len(row)==6&&strings.HasPrefix(row[3],a[9]+"/"){table=row[len(row)-1]}}
  }
  if (k.allTunnelsLost&&strings.HasPrefix(table,"wgc"))||table=="wgc1"&&k.lost{table="main"}
  if table=="main"{return a[3]+" dev ppp0",nil}
  return a[3]+" dev "+table+" table "+table,nil
 }
 return "",fmt.Errorf("unexpected ip %v",a)
}
func(k *fullKernel)Run(_ context.Context,bin string,a ...string)(string,error){
 switch bin{
 case "ip":
  if strings.Join(a," ")=="link show"{
   out:="1: lo: <LOOPBACK,UP> mtu 65536\n2: br0: <BROADCAST,UP> mtu 1500\n";if k.allTunnelsLost{return out,nil};out+="3: wgc2: <UP> mtu 1420\n"
   if !k.lost{out+="4: wgc1: <UP> mtu 1420\n"};if k.thirdTunnel{out+="5: wgc3: <UP> mtu 1420\n"};return out,nil
  };return k.ip(a)
 case "iptables","ip6tables":return k.firewall(bin,a)
 case "cru":if len(a)==1&&a[0]=="l"{return "",nil}
 case "nvram":if strings.Join(a," ")=="get dhcp_staticlist"{out:="<02:00:00:00:00:10>192.0.2.10>Online<02:00:00:00:00:11>192.0.2.11>Other";if k.extraHosts{out+="<02:00:00:00:00:12>192.0.2.12>Third<02:00:00:00:00:13>192.0.2.13>Fourth"};return out,nil}
 case "wg":
  if strings.Join(a," ")=="show interfaces"{if k.allTunnelsLost{return "",nil};out:="wgc2";if !k.lost{out="wgc1 "+out};if k.thirdTunnel{out+=" wgc3"};return out,nil}
  if len(a)==3&&a[2]=="latest-handshakes"{return fmt.Sprintf("peer %d",k.now-30),nil}
 case "ping","ping6":
  if len(a)>1&&a[0]=="-I"{
   ms:="50/50/50";if a[1]=="wgc2"{ms="10/10/10"}
   return "3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = "+ms+" ms",nil
  }
 }
 return "",fmt.Errorf("unexpected native command %s %v",bin,a)
}
func TestFullCommandAdaptersStructuralFailoverWithUnobservedClient(t *testing.T){
 ctx:=context.Background();k:=newFull(t);files:=integrationFiles{}
 p,e:=config.Adaptive("balanced");if e!=nil{t.Fatal(e)}
 root:=filepath.Join(t.TempDir(),"runtime");if e=os.Mkdir(root,0700);e!=nil{t.Fatal(e)}
 ctl:=control.Controller{LockPath:filepath.Join(root,"lock"),Journal:control.Store{Path:filepath.Join(root,"journal")}}
 store:=runtime.Store{Path:filepath.Join(root,"committed")}
 prepare:=func(now int64)(Prepared,health.Sample){
  t.Helper();k.now=now
  old:=discovery.Read(ctx,k,files,now-20)
  measured,e:=health.Measure(ctx,k,p,old,func()time.Time{return time.Unix(now-10,0)});if e!=nil{t.Fatal(e)}
  cur:=discovery.Read(ctx,k,files,now)
  prior,e:=store.Load(integrationBoot);if e!=nil{t.Fatal(e)}
  audit:=preflight.Audit(ctx,k,cur,func() (l kernelrules.Ledger){if prior!=nil{return prior.Kernel.Ledger};return}(),func()[]firewall.Chain{if prior!=nil{return prior.Kernel.Chains};return nil}())
  if !audit.Ready{t.Fatalf("audit %+v",audit)}
  s:=health.Sample{Snapshot:old,Result:measured}
  q,e:=Prepare(p,integrationBoot,prior,s,cur,audit.LAN,now);if e!=nil{t.Fatal(e)}
  return q,s
 }
 execute:=func(q Prepared,s health.Sample)(bool,bool,error){
  t.Helper()
  req,e:=q.Request();if e!=nil{t.Fatal(e)}
  o:=&observer.Observer{Runner:k,Files:files,Store:store,Hooks:"/jffs/scripts",Clock:func()time.Time{return time.Unix(k.now,0)},Before:q.Before,After:*q.After,Sample:s,Profile:p,Target4:"1.1.1.1",Target6:"2606:4700:4700::1111"}
  v,e:=kernelbackend.Run(ctx,ctl,k,firewall.Driver{Runner:k},o,req)
  if v.RecoveryRequired{t.Fatalf("unexpected recovery requirement: %+v %v",v,e)}
  return v.Committed,v.RolledBack,e
 }
 q,s:=prepare(1000)
 if q.Action!="bootstrap"{t.Fatalf("bootstrap %+v",q)}
 if ok,_,e:=execute(q,s);!ok||e!=nil{t.Fatalf("bootstrap %v %v",ok,e)}
 k.lost,k.offline=true,true
 q,s=prepare(1300)
 if q.Action!="switch"||q.After.Kernel.Assignments[0].Destination!="wgc2"||q.After.Kernel.Assignments[1].Destination!="wgc1"{t.Fatalf("isolated failover %+v",q)}
 k.fail6=true
 if ok,back,e:=execute(q,s);ok||!back||e==nil{t.Fatalf("rollback %v %v %v",ok,back,e)}
 restored,e:=store.Load(integrationBoot);if e!=nil||restored.Kernel.Assignments[0].Destination!="wgc1"{t.Fatalf("restore %+v %v",restored,e)}
 q,s=prepare(1310)
 if ok,_,e:=execute(q,s);!ok||e!=nil{t.Fatalf("retry %v %v",ok,e)}
 committed,e:=store.Load(integrationBoot);if e!=nil||committed.Kernel.Assignments[0].Destination!="wgc2"||committed.Kernel.Assignments[1].Destination!="wgc1"{t.Fatalf("commit %+v %v",committed,e)}
 if j,e:=ctl.Journal.Load();e!=nil||j!=nil{t.Fatalf("uncleared journal %+v %v",j,e)}
 for _,table:=range k.tables{for n:=range table.chains{if n=="NX4TX"||n=="NX6TX"{t.Fatal("temporary chain retained")}}}
}
