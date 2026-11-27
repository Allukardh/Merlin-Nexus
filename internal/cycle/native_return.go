package cycle

import(
 "context"
 "fmt"
 "net/netip"
 "reflect"
 "strconv"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routeverify"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// nativeReturnCandidate is a deliberately narrow, read-only eligibility
// check. It does not prove forwarding or authorize removal. The old
// overlay must be independently restorable, the same DHCP identity must
// still exist, and no enabled Director policy may claim the source.
func nativeReturnCandidate(s discovery.Snapshot,a routing.Assignment,prior kernelrules.Ledger)error{
 if e:=nativeReturnIdentity(s,a);e!=nil{return e}
 if e:=prior.Validate();e!=nil{return e}
 overlay:=false
 for _,v:=range prior.IPv4{if v.Source==a.IP&&priorOverlay(a.Destination,v.Table){overlay=true}}
 if !overlay{return fmt.Errorf("prior policy cannot be restored without native base")}
 actual,e:=kernelrules.ParseReserved(kernelrules.V4,s.Rules4);if e!=nil{return e}
 // Only rules matching the exact ledger may be considered owned. This
 // preflight is for a stable prior policy, not a mixed recovery state.
 if len(actual)!=len(prior.IPv4){return fmt.Errorf("prior IPv4 ledger drift")}
 for i,v:=range actual{if v!=prior.IPv4[i]{return fmt.Errorf("prior IPv4 ledger drift")}}
 return nil
}
func nativeReturnIdentity(s discovery.Snapshot,a routing.Assignment)error{
 if !s.ObservationComplete||s.IntentFingerprint==""{return fmt.Errorf("incomplete native return inventory")}
 mac,e:=normalizedMAC(a.MAC);if e!=nil{return e}
 ip,e:=netip.ParseAddr(a.IP);if e!=nil||!ip.Is4()||ip.String()!=a.IP{return fmt.Errorf("invalid native return IPv4")}
 count:=0
 for _,v:=range s.Inventory.Reservations{
  m,e:=normalizedMAC(v.MAC);if e!=nil{return e}
  if v.IPv4==a.IP||m==mac{
   if v.IPv4!=a.IP||m!=mac{return fmt.Errorf("removed host reservation changed")}
   count++
  }
 }
 if count!=1{return fmt.Errorf("removed host reservation missing or duplicate")}
 for _,v:=range s.Inventory.Hosts{
  m,e:=normalizedMAC(v.MAC);if e!=nil{return e}
  if v.IPv4==a.IP||m==mac{return fmt.Errorf("host still managed or rebound")}
 }
 for _,v:=range s.Inventory.VPNRules{
  if v.Enabled&&v.LocalIPv4==a.IP{return fmt.Errorf("native return to enabled Director rule requires separate contract")}
 }
 if e:=nativeReturnSelectors(s.Rules4,a.IP,true);e!=nil{return e}
 if e:=nativeReturnSelectors(s.Rules6,"",false);e!=nil{return e}
 if !s.NeighborsRead{return fmt.Errorf("removed host neighbor identity unknown")}
 for _,v:=range s.Neighbors{m,e:=normalizedMAC(v.MAC);if e==nil&&m==mac{return nil}}
 return fmt.Errorf("removed host has no usable IPv6 neighbor")
}

 // First supported native return: default main lookup and unrelated exact
 // IPv4 source rules only. Reject unknown/negated/compound selectors and
 // every non-default IPv6 rule outside the reserved range.
func nativeReturnSelectors(raw,ip string,v4 bool)error{
 main,local:=false,false
 seen:=map[int]bool{}
 for _,line:=range strings.Split(raw,"\n"){
  f:=strings.Fields(line);if len(f)==0{continue}
  n,e:=strconv.Atoi(strings.TrimSuffix(f[0],":"));if e!=nil||n<0||!strings.HasSuffix(f[0],":"){return fmt.Errorf("malformed native rule")}
  if (v4&&n>=kernelrules.First4&&n<=kernelrules.Last4)||(!v4&&n>=kernelrules.First6&&n<=kernelrules.Last6){continue}
  if seen[n]||len(f)!=5||f[1]!="from"||f[3]!="lookup"{return fmt.Errorf("ambiguous native selector")}
  seen[n]=true
  if f[2]=="all"{
   switch{
   case n==0&&(f[4]=="local"||f[4]=="255"):local=true
   case n==32766&&(f[4]=="main"||f[4]=="254"):main=true
   case n==32767&&(f[4]=="default"||f[4]=="253"):
   default:return fmt.Errorf("unexpected native default selector")
   }
   continue
  }
  if !v4||n<10000||n>=32766{return fmt.Errorf("unsupported native policy for return")}
  src,e:=netip.ParseAddr(strings.TrimSuffix(f[2],"/32"))
  if e!=nil||!src.Is4()||src.String()==ip{return fmt.Errorf("native source selector may claim removed host")}
  if len(f[4])!=4||!strings.HasPrefix(f[4],"wgc")||f[4][3]<'1'||f[4][3]>'5'{return fmt.Errorf("unknown native table")}
 }
 if !main||!local{return fmt.Errorf("native default policy incomplete")}
 return nil
}
func nativeReturnScope(s discovery.Snapshot,a routing.Assignment,lan firewall.LAN)error{
 ip,e:=netip.ParseAddr(a.IP);if e!=nil{return e}
 inside:=false
 for _,raw:=range lan.Local4{p,e:=netip.ParsePrefix(raw);if e!=nil{return e};inside=inside||p.Contains(ip)}
 if !inside{return fmt.Errorf("removed IPv4 outside connected LAN")}
 mac,e:=normalizedMAC(a.MAC);if e!=nil{return e}
 for _,n:=range s.Neighbors{
  m,e:=normalizedMAC(n.MAC);if e!=nil{return e};if m!=mac{continue}
  ip,e:=netip.ParseAddr(n.Address);if e!=nil{return e}
  inside=false
  for _,raw:=range lan.Local6{p,e:=netip.ParsePrefix(raw);if e!=nil{return e};inside=inside||p.Contains(ip)}
  if !inside{return fmt.Errorf("removed IPv6 outside connected LAN")}
 }
 return nil
}
func verifyNativeReturn(ctx context.Context,r systemio.Runner,s discovery.Snapshot,a routing.Assignment,lan firewall.LAN,target4,target6 string)error{
 if e:=nativeReturnIdentity(s,a);e!=nil{return e}
 if e:=nativeReturnScope(s,a,lan);e!=nil{return e}
 return routeverify.VerifyNativeMain(ctx,r,lan.Interface,a.IP,a.MAC,target4,target6,s.WAN4.Interface,s.WAN6.Interface)
}

// nativeZeroScope proves explicit zero selection and all affected identities
// without requiring a fabricated committed record.
func nativeZeroScope(s discovery.Snapshot,hosts []routing.Assignment,l firewall.LAN,intent string,minUnix,now int64,ledger kernelrules.Ledger)error{
 if now<minUnix||!freshIntent(s,now)||s.Inventory.IntentStatus!=inventory.IntentZero||len(s.Inventory.VPNRules)==0||len(s.Inventory.Hosts)!=0||s.IntentFingerprint!=intent{return fmt.Errorf("explicit zero intent or clock changed")}
 if !s.WAN4.ReadOK||!s.WAN4.Coverage||!s.WAN6.ReadOK||!s.WAN6.Coverage{return fmt.Errorf("native WAN route coverage unavailable")}
 if l.Interface!="br0"{return fmt.Errorf("unsupported retirement LAN")}
 v4,e:=preflight.ConnectedPrefixes(s.WAN4.Raw,l.Interface,true);if e!=nil{return e}
 v6,e:=preflight.ConnectedPrefixes(s.WAN6.Raw,l.Interface,false);if e!=nil{return e}
 if len(v4)==0||len(v6)==0||!reflect.DeepEqual(v4,l.Local4)||!reflect.DeepEqual(v6,l.Local6){return fmt.Errorf("retirement LAN changed")}
 if e=ledger.Verify(s.Rules4,s.Rules6);e!=nil{return e}
 for _,h:=range hosts{
  if e=nativeReturnIdentity(s,h);e!=nil{return fmt.Errorf("host %s: %w",h.IP,e)}
  if e=nativeReturnScope(s,h,l);e!=nil{return fmt.Errorf("host %s: %w",h.IP,e)}
 }
 return nil
}

