// Package preflight performs conservative read-only native collision checks.
// It does not certify that real packets will follow the requested route.
package preflight

import(
 "context"
 "fmt"
 "net/netip"
 "sort"
 "strconv"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type Report struct{
 IntentFingerprint string `json:"intent_fingerprint"`
 LAN firewall.LAN `json:"lan"`
 Issues []string `json:"issues"`
 Ready bool `json:"ready"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// ConnectedPrefixes accepts only canonical directly connected kernel routes
// to the requested LAN in the main table, not arbitrary RFC1918 exceptions.
func ConnectedPrefixes(raw,lan string,v4 bool)([]string,error){
 seen:=map[string]bool{}
 var out []string
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)==0{continue}
  dev,proto:="","";via:=false
  for i:=1;i<len(f);i++{
   switch f[i]{
   case "via","nexthop":via=true
   case "dev","proto":
    k:=f[i];if i+1>=len(f){return nil,fmt.Errorf("incomplete route row")};i++
    if k=="dev"{if dev!=""{return nil,fmt.Errorf("ambiguous route device")};dev=f[i]}else{proto=f[i]}
   }
  }
  if dev!=lan||proto!="kernel"||via{continue}
  p,e:=netip.ParsePrefix(f[0])
  if e!=nil||p!=p.Masked()||p.Addr().Is4()!=v4||p.Addr().Is4In6(){return nil,fmt.Errorf("invalid connected prefix %q",f[0])}
  if (v4&&p.Bits()<8)||(!v4&&p.Bits()<32){return nil,fmt.Errorf("unexpectedly broad connected prefix")}
  if !seen[p.String()]{out=append(out,p.String());seen[p.String()]=true}
 }
 sort.Strings(out)
 return out,nil
}

func maskOf(v string)(uint64,error){
 parts:=strings.Split(v,"/")
 if len(parts)>2{return 0,fmt.Errorf("invalid mark")}
 if _,e:=strconv.ParseUint(parts[0],0,32);e!=nil{return 0,e}
 if len(parts)==1{return 0xffffffff,nil}
 return strconv.ParseUint(parts[1],0,32)
}

// MarkConflicts scans the native mangle rules for writes/restore operations
// touching the chosen mark bits. It is deliberately conservative: unknown
// forms of MARK/CONNMARK and broad restore masks are blockers.
func MarkConflicts(raw string,owned map[string]bool)[]string{
 var out []string
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)<4||f[0]!="-A"||owned[f[1]]{continue}
  target:=""
  for i:=2;i+1<len(f);i++{if f[i]=="-j"||f[i]=="--jump"{target=f[i+1]}}
  if target!="MARK"&&target!="CONNMARK"{continue}
  var mask uint64;known:=false
  for i:=2;i<len(f);i++{
   switch f[i]{
   case "--set-mark","--set-xmark","--or-mark","--xor-mark","--and-mark":
    op:=f[i];if i+1>=len(f){continue};i++
    m,e:=maskOf(f[i]);if e!=nil{continue}
    if op=="--or-mark"||op=="--xor-mark"||op=="--and-mark"{
     n,e:=strconv.ParseUint(f[i],0,32);if e!=nil{continue};m=n;if op=="--and-mark"{m=0xffffffff^n}
    }else{
     // set-xmark may XOR value bits outside mask; include those too.
     n,e:=strconv.ParseUint(strings.Split(f[i],"/")[0],0,32);if e!=nil{continue};m|=n
    }
    mask|=m;known=true
   case "--restore-mark":
    m:=uint64(0xffffffff)
    for j:=2;j+1<len(f);j++{if f[j]=="--nfmask"||f[j]=="--mask"||f[j]=="--ctmask"{n,e:=strconv.ParseUint(f[j+1],0,32);if e==nil&&f[j]!="--ctmask"{m=n}}}
    mask|=m;known=true
   }
  }
  // Saving a packet mark changes only the conntrack mark, but may affect a
  // later restore. Report unknown forms instead of assuming safety.
  if !known||mask&kernelrules.Mask6!=0{out=append(out,"potential native mark conflict: "+line)}
 }
 return out
}

// LegacyLines reports legacy hook/cron/firewall signatures in observed text.
// This is a collision check, not proof of packet safety.
func LegacyLines(raw string)bool{
 v:=strings.ToLower(raw)
 return strings.Contains(v,"mwg6")||strings.Contains(v,"merlin-wg-ipv6")||strings.Contains(v,"avpctl")||strings.Contains(v,"/jffs/addons/avp")||strings.Contains(v,"avp-cycle")||strings.Contains(v,"avp-eng")
}
func legacyLines(raw string)bool{return LegacyLines(raw)}
func chainNames(raw string)[]string{
 var names []string
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)==2&&f[0]=="-N"&&strings.HasPrefix(f[1],"NX"){names=append(names,f[1])}
 }
 return names
}

// Audit is intentionally suitable for a clean first activation. Existing
// Nexus chains must be proved by exact driver inspection separately, and
// staged names are never silently adopted by this audit.
func Audit(ctx context.Context,r systemio.Runner,s discovery.Snapshot,ledger kernelrules.Ledger,owned []firewall.Chain)Report{
 out:=Report{IntentFingerprint:s.IntentFingerprint,LAN:firewall.LAN{Interface:"br0"}}
 issue:=func(v string){out.Issues=append(out.Issues,v)}
 if !s.ObservationComplete||s.IntentFingerprint==""{issue("incomplete discovery")}
 if e:=ledger.Verify(s.Rules4,s.Rules6);e!=nil{issue(e.Error())}
 var err error
 out.LAN.Local4,err=ConnectedPrefixes(s.WAN4.Raw,"br0",true);if err!=nil{issue(err.Error())}
 out.LAN.Local6,err=ConnectedPrefixes(s.WAN6.Raw,"br0",false);if err!=nil{issue(err.Error())}
 if len(out.LAN.Local4)==0{issue("no connected IPv4 LAN prefix")}
 if len(out.LAN.Local6)==0{issue("no connected IPv6 LAN prefix")}
 for _,h:=range s.Inventory.Hosts{
  a,e:=netip.ParseAddr(h.IPv4);inside:=false
  if e==nil{for _,v:=range out.LAN.Local4{p,_:=netip.ParsePrefix(v);if p.Contains(a){inside=true}}}
  if !inside{issue("managed host outside verified LAN")}
 }
 if r==nil{issue("missing runner");return out}
 raw,e:=r.Run(ctx,"cru","l")
 if e!=nil{issue("cron inspection unavailable")}else if LegacyLines(raw){issue("legacy cron remains")}
 known:=map[string]firewall.Chain{}
 for _,c:=range owned{known[c.Binary+"/"+c.Table+"/"+c.Name]=c}
 for _,pair:=range [][2]string{{"iptables","filter"},{"ip6tables","filter"},{"ip6tables","mangle"}}{
  raw,e=r.Run(ctx,pair[0],"-t",pair[1],"-S")
  if e!=nil||strings.TrimSpace(raw)==""{issue("firewall inspection unavailable: "+pair[0]+"/"+pair[1]);continue}
  if LegacyLines(raw){issue("legacy firewall objects remain: "+pair[0]+"/"+pair[1])}
  ownedNames:=map[string]bool{}
  for _,name:=range chainNames(raw){
   c,ok:=known[pair[0]+"/"+pair[1]+"/"+name]
   if !ok{issue("unowned Nexus chain "+name);continue}
   o,e:=(firewall.Driver{Runner:r}).Inspect(ctx,c)
   if e!=nil||!o.Complete{issue("owned chain not exact: "+name);continue}
   ownedNames[name]=true
  }
  if pair[0]=="ip6tables"&&pair[1]=="mangle"{for _,v:=range MarkConflicts(raw,ownedNames){issue(v)}}
 }
 out.Ready=len(out.Issues)==0&&ctx.Err()==nil
 return out
}
