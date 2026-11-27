package cycle

import(
 "fmt"
 "net/netip"
 "strconv"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// nativeReturnCandidate is a deliberately narrow, read-only eligibility
// check. It does not prove forwarding or authorize removal. The old
// overlay must be independently restorable, the same DHCP identity must
// still exist, and no enabled Director policy may claim the source.
func nativeReturnCandidate(s discovery.Snapshot,a routing.Assignment,prior kernelrules.Ledger)error{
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
 if e:=prior.Validate();e!=nil{return e}
 overlay:=false
 for _,v:=range prior.IPv4{if v.Source==a.IP&&priorOverlay(a.Destination,v.Table){overlay=true}}
 if !overlay{return fmt.Errorf("prior policy cannot be restored without native base")}
 actual,e:=kernelrules.ParseReserved(kernelrules.V4,s.Rules4);if e!=nil{return e}
 // Only rules matching the exact ledger may be considered owned. This
 // preflight is for a stable prior policy, not a mixed recovery state.
 if len(actual)!=len(prior.IPv4){return fmt.Errorf("prior IPv4 ledger drift")}
 for i,v:=range actual{if v!=prior.IPv4[i]{return fmt.Errorf("prior IPv4 ledger drift")}}
 for _,line:=range strings.Split(s.Rules4,"\n"){
  f:=strings.Fields(line);if len(f)==0{continue}
  n,e:=strconv.Atoi(strings.TrimSuffix(f[0],":"));if e!=nil{return fmt.Errorf("malformed native rule")}
  if n>=kernelrules.First4&&n<=kernelrules.Last4{continue}
  for i:=1;i+1<len(f);i++{
   if f[i]!="from"&&f[i]!="to"{continue}
   v:=f[i+1]
   if v=="all"||v=="0.0.0.0/0"{continue}
   if addr,e:=netip.ParseAddr(v);e==nil&&addr==ip{return fmt.Errorf("native selector still claims removed host")}
   if p,e:=netip.ParsePrefix(v);e==nil&&p.Contains(ip)&&p.Bits()>0{return fmt.Errorf("native prefix selector covers removed host")}
  }
 }
 if !s.NeighborsRead{return fmt.Errorf("removed host neighbor identity unknown")}
 for _,v:=range s.Neighbors{m,e:=normalizedMAC(v.MAC);if e==nil&&m==mac{return nil}}
 return fmt.Errorf("removed host has no usable IPv6 neighbor")
}
