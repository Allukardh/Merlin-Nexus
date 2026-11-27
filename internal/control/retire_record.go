package control
import(
 "fmt"
 "net"
 "net/netip"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

type RetirementMode string
const (
 RetirementRestorable RetirementMode = "restorable_overlay"
 RetirementForwardOnly RetirementMode = "forward_only"
)

// validateRetirementScope checks independent low-level assignment and
// ledger evidence. Typed cycle decoding must still reconstruct the
// complete immutable runtime records and firewall specifications.
func(r Record)validateRetirementScope()error{
 if len(r.Transition.Previous)==0||len(r.Transition.Desired)!=0||len(r.After.IPv4)+len(r.After.IPv6)!=0||len(r.Firewall.Before)!=3||len(r.Firewall.After.Final)!=0||len(r.Firewall.After.Temporary)!=2||len(r.Firewall.After.AffectedMACs)!=len(r.Transition.Previous){return fmt.Errorf("invalid retirement scope")}
 ips,macs:=map[string]string{},map[string]bool{}
 wanted6:=map[int]kernelrules.Rule{}
 for _,a:=range r.Transition.Previous{
  ip,e:=netip.ParseAddr(a.IP);m,me:=net.ParseMAC(a.MAC)
  if e!=nil||!ip.Is4()||ip.String()!=a.IP||me!=nil||len(m)!=6||ips[a.IP]!=""||macs[strings.ToUpper(m.String())]{return fmt.Errorf("invalid retirement host identity")}
  macs[strings.ToUpper(m.String())]=true
  n:=0;table:=a.Destination
  if table=="wan"{n=6;table="main"}else if len(table)==4&&strings.HasPrefix(table,"wgc")&&table[3]>='1'&&table[3]<='5'{n=int(table[3]-'0')}
  if n==0{return fmt.Errorf("invalid retirement destination")}
  ips[a.IP]=table
  wanted6[12100+n]=kernelrules.Rule{Family:kernelrules.V6,Priority:12100+n,Source:"all",Mark:n*0x10000,Table:table}
 }
 if len(r.Before.IPv6)!=len(wanted6){return fmt.Errorf("retirement IPv6 destination coverage mismatch")}
 for _,v:=range r.Before.IPv6{if wanted6[v.Priority]!=v{return fmt.Errorf("retirement IPv6 rule mismatch")}}
 for _,v:=range r.Before.IPv4{if ips[v.Source]!=v.Table{return fmt.Errorf("retirement IPv4 overlay mismatch")}}
 for _,raw:=range r.Firewall.After.AffectedMACs{
  if !macs[raw]{return fmt.Errorf("retirement guard identity mismatch")}
  delete(macs,raw)
 }
 if len(macs)!=0{return fmt.Errorf("incomplete retirement guard identity")}
 derived:=RetirementRestorable
 if len(r.Before.IPv4)!=len(ips){derived=RetirementForwardOnly}
 if r.RetirementMode==""{
  if len(ips)!=1||derived!=RetirementRestorable{return fmt.Errorf("legacy retirement requires one restorable overlay")}
 }else if r.RetirementMode!=derived{return fmt.Errorf("retirement mode does not match owned overlays")}
 if derived==RetirementForwardOnly&&strings.HasPrefix(r.Phase,"retire_rollback"){return fmt.Errorf("forward-only retirement cannot roll back")}
 return nil
}
func(r Record)validateRetirement()error{
 if strings.HasPrefix(r.Phase,"retire_")!=(r.Retirement!=nil){return fmt.Errorf("retirement phase/payload mismatch")}
 if r.Retirement==nil{if r.RetirementMode!=""{return fmt.Errorf("retirement mode without payload")};return nil}
 f:=r.Retirement
 if r.Forward!=nil||r.Activation!=nil||r.Repair!=nil||r.Identity==nil||r.Identity.BeforeAbsent||r.Identity.BeforeDigest==r.Identity.AfterDigest||r.Transition.PreviousIntentFingerprint==""||r.Firewall==nil||r.Result!=nil||!f.GuardProtocol{return fmt.Errorf("incomplete retirement evidence")}
 if e:=r.validateRetirementScope();e!=nil{return e}
 x,e:=compactDigest(f.Before);if e!=nil{return e};y,e:=compactDigest(f.After);if e!=nil{return e}
 if x!=r.Identity.BeforeDigest||y!=r.Identity.AfterDigest{return fmt.Errorf("retirement digest mismatch")}
 if len(f.Guards)>2||(r.Phase=="retire_prepare"&&len(f.Guards)!=0){return fmt.Errorf("invalid retirement guard count")}
 for i,v:=range f.Guards{if v.Name!=r.Firewall.After.Temporary[i].Name||(v.Status!="started"&&v.Status!="attached")||(i<len(f.Guards)-1&&v.Status!="attached"){return fmt.Errorf("invalid retirement guard receipt")}}
 if r.Phase!="retire_prepare"{
  if len(r.Stages)!=2{return fmt.Errorf("incomplete retirement stages")}
  for _,v:=range r.Stages{if v.Status!="created_complete"{return fmt.Errorf("unconfirmed retirement stage")}}
 }
 if r.Phase!="retire_prepare"&&r.Phase!="retire_guard"&&(len(f.Guards)!=2||f.Guards[1].Status!="attached"){return fmt.Errorf("incomplete retirement guards")}
 return nil
}
