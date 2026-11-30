package measureproof

import (
 "context"
 "crypto/sha256"
 "errors"
 "fmt"
 "net/netip"
 "slices"
 "strconv"
 "strings"
 "time"
)

// EnvironmentReader is supplied only by a trusted native adapter. No output
// is logged. This collector has no policy writer or active-probe capability.
type EnvironmentReader interface {
 Run(context.Context,string,...string)(string,error)
}

const maxNativeCapture=10*time.Second

func ReadEnvironment(ctx context.Context,r EnvironmentReader,iface string,target netip.AddrPort)(Environment,error){
 return readEnvironment(ctx,r,iface,target,time.Now)
}

func readEnvironment(ctx context.Context,r EnvironmentReader,iface string,target netip.AddrPort,clock func()time.Time)(Environment,error){
 return readEnvironmentWithProjection(ctx,r,iface,target,clock,nil)
}

// The ordinary reader remains baseline-only. The private projection seam
// is used only by the guard invariant collector; it transforms observed
// policy bytes after strict shape checks, never executes a command.
type environmentPolicyProjection func(rules,filter,boot,addresses string,index uint32)(string,string,error)

func readEnvironmentWithProjection(ctx context.Context,r EnvironmentReader,iface string,target netip.AddrPort,clock func()time.Time,project environmentPolicyProjection)(Environment,error){
 fail:=func(stage string)(Environment,error){return Environment{},fmt.Errorf("measurement environment unavailable: %s",stage)}
 if r==nil||clock==nil||ctx.Err()!=nil||!knownInterface(iface)||!publicTarget(target.Addr())||target.Port()!=443{return fail("scope")}
 ctx,cancel:=context.WithTimeout(ctx,maxNativeCapture);defer cancel()
 start:=clock()
 read:=func(name string,args ...string)(NativeRead,error){
  if e:=ctx.Err();e!=nil{return NativeRead{},e}
  s,e:=r.Run(ctx,name,args...);v:=NativeRead{e==nil,s}
  if e!=nil||ctx.Err()!=nil||!validRead(v){return NativeRead{},errors.New("native read failed")}
  return v,nil
 }
 boot,e:=read("cat","/proc/sys/kernel/random/boot_id");if e!=nil{return fail("boot")}
 rules,e:=read("ip","-6","rule","show");if e!=nil||(project==nil&&!nativeBaseline(rules.Raw)){return fail("baseline")}
 addresses,e:=read("ip","-6","addr","show","dev",iface);if e!=nil{return fail("addresses")}
 index,ok:=nativeAddressIndex(addresses.Raw,iface);if !ok{return fail("address identity")}
 main,e:=read("ip","-6","route","show","table","main");if e!=nil{return fail("main table")}
 path:=main
 if iface!="ppp0" {path,e=read("ip","-6","route","show","table",iface);if e!=nil{return fail("path table")}}
 mangle,e:=read("ip6tables","-t","mangle","-S");if e!=nil||!nativeMangle(mangle.Raw){return fail("mangle")}
 filter,e:=read("ip6tables","-t","filter","-S");if e!=nil{return fail("filter")}
 raw,e:=read("ip6tables","-t","raw","-S");if e!=nil{return fail("raw")}
 baselineRules,baselineFilter:=rules,filter
 if project!=nil{
  a,b,e:=project(rules.Raw,filter.Raw,boot.Raw,addresses.Raw,index)
  if e!=nil||!nativeBaseline(a)||!validRead(NativeRead{true,b}){return fail("policy projection")}
  if _,_,e=projectPilotFirewallTable("raw",raw.Raw);e!=nil{return fail("raw projection")}
  baselineRules,baselineFilter=NativeRead{true,a},NativeRead{true,b}
 }
 marks,e:=read("wg","show","all","fwmark");if e!=nil||!nativeMarks(marks.Raw){return fail("fwmark")}
 // Outer WireGuard transport can use IPv4. Include these observations in
 // the fingerprint, without inferring the actual transport egress.
 rules4,e:=read("ip","-4","rule","show");if e!=nil{return fail("IPv4 rules")}
 main4,e:=read("ip","-4","route","show","table","main");if e!=nil{return fail("IPv4 main")}
 mangle4,e:=read("iptables","-t","mangle","-S");if e!=nil||!nativeMangle(mangle4.Raw){return fail("IPv4 mangle")}
 in:=EnvironmentInput{BootID:strings.TrimSpace(boot.Raw),Interface:iface,IfIndex:index,Target:target,Addresses:addresses,MainTable:main,PathTable:path,Rules:baselineRules,Mangle:mangle,Filter:baselineFilter,RawFirewall:raw}
 if iface!="ppp0"{
  key,e:=read("wg","show",iface,"public-key");if e!=nil{return fail("public key")}
  peers,e:=read("wg","show",iface,"peers");if e!=nil{return fail("peers")}
  ends,e:=read("wg","show",iface,"endpoints");if e!=nil{return fail("endpoints")}
  allowed,e:=read("wg","show",iface,"allowed-ips");if e!=nil{return fail("allowed IPs")}
  in.LinkPublicKey=strings.TrimSpace(key.Raw)
  p:=strings.Fields(peers.Raw);ep:=strings.Fields(ends.Raw);ap:=strings.Fields(allowed.Raw)
  if len(p)!=1||len(ep)!=2||len(ap)<2||ep[0]!=p[0]||ap[0]!=p[0]{return fail("ambiguous peer")}
  in.PeerPublicKey=p[0]
  in.PeerEndpoint,e=netip.ParseAddrPort(ep[1]);if e!=nil{return fail("peer endpoint")}
  for _,s:=range ap[1:]{
   prefix,e:=netip.ParsePrefix(s);if e!=nil{return fail("peer prefix")};in.PeerAllowedIPs=append(in.PeerAllowedIPs,prefix)
  }
 }
 // Re-read boundary identity and exact policy. This is not an atomic snapshot.
 finalRules,e:=read("ip","-6","rule","show");if e!=nil||finalRules.Raw!=rules.Raw{return fail("policy changed")}
 finalBoot,e:=read("cat","/proc/sys/kernel/random/boot_id");if e!=nil||finalBoot.Raw!=boot.Raw{return fail("boot changed")}
 end:=clock()
 if start.IsZero()||!end.After(start)||end.Sub(start)>maxNativeCapture||ctx.Err()!=nil{return fail("capture window")}
 in.At=end
 env,e:=CaptureEnvironment(in);if e!=nil{return fail("invalid capture")}
 env.started=start
 h:=sha256.New();framed(h,"nexus-native-environment-v1");framed(h,string(env.digest[:]))
 for _,v:=range []NativeRead{marks,rules4,main4,mangle4}{framed(h,v.Raw)}
 copy(env.digest[:],h.Sum(nil))
 return env,nil
}

func nativeRows(raw string)[]string{
 var rows []string
 for _,line:=range strings.Split(raw,"\n"){if s:=strings.Join(strings.Fields(line)," ");s!=""{rows=append(rows,s)}}
 return rows
}
func nativeBaseline(raw string)bool{return slices.Equal(nativeRows(raw),[]string{"0: from all lookup local","32766: from all lookup main"})}
func nativeMarks(raw string)bool{
 rows:=nativeRows(raw);slices.Sort(rows)
 return slices.Equal(rows,[]string{"wgc1 off","wgc2 off","wgc3 off","wgc4 off","wgc5 off"})
}
func nativeMangle(raw string)bool{
 expected:=map[string]bool{}
 for _,chain:=range []string{"PREROUTING","INPUT","FORWARD","OUTPUT","POSTROUTING"}{expected["-P "+chain+" ACCEPT"]=true}
 for i:=1;i<=5;i++{expected[fmt.Sprintf("-A PREROUTING -i wgc%d -j MARK --set-xmark 0x1/0x1",i)]=true;expected[fmt.Sprintf("-A POSTROUTING -o wgc%d -j MARK --set-xmark 0x1/0x1",i)]=true}
 for _,row:=range nativeRows(raw){if !expected[row]{return false};delete(expected,row)}
 return len(expected)==0
}
func nativeAddressIndex(raw,iface string)(uint32,bool){
 rows:=nativeRows(raw);if len(rows)<2{return 0,false}
 f:=strings.Fields(rows[0]);if len(f)<3||f[1]!=iface+":"||!strings.HasSuffix(f[0],":"){return 0,false}
 n,e:=strconv.ParseUint(strings.TrimSuffix(f[0],":"),10,32);if e!=nil||n==0{return 0,false}
 flags:=strings.Trim(f[2],"<>");if !slices.Contains(strings.Split(flags,","),"UP"){return 0,false}
 global:=0
 for _,row:=range rows[1:]{
  f:=strings.Fields(row)
  switch f[0]{
  case "inet6":
   if len(f)<4||f[2]!="scope"{return 0,false}
   p,e:=netip.ParsePrefix(f[1]);if e!=nil||!p.Addr().Is6()||p.Addr().Is4In6(){return 0,false}
   if f[3]=="global"{
    if !publicTarget(p.Addr()){return 0,false}
    for _,flag:=range f[4:]{switch flag{case "tentative","dadfailed","deprecated","optimistic":return 0,false}}
    global++
   }else if f[3]!="link"||!p.Addr().IsLinkLocalUnicast(){return 0,false}
  case "valid_lft":
   if len(f)!=4||f[2]!="preferred_lft"{return 0,false}
  default:return 0,false
  }
 }
 return uint32(n),global==1
}
