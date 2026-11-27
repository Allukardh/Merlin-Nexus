package control

import(
 "encoding/json"
 "fmt"
 "net"
 "net/netip"
 "reflect"
 "sort"
 "strings"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)

// PartialRemovalEvidence is independent of existing intent/retirement
// protocols. The typed adapter must reconstruct both canonical records.
// Reverse evidence preserves the original forward receipts. No writer
// is enabled by the journal.
type PartialRemovalEvidence struct{
 Before json.RawMessage `json:"before"`
 After json.RawMessage `json:"after"`
 Mode RetirementMode `json:"mode"`
 Reverse *PartialReverseEvidence `json:"reverse,omitempty"`
 Guards []StageEvidence `json:"guards,omitempty"`
 Swap []StageEvidence `json:"swap,omitempty"`
 Rules []StageEvidence `json:"rules,omitempty"`
 Released []StageEvidence `json:"released,omitempty"`
 Removed []StageEvidence `json:"removed,omitempty"`
}

func partialRuleName(v kernelrules.Rule)string{return fmt.Sprintf("%s/%d",v.Family,v.Priority)}

// PartialRemovalDeletes derives a deletion-only ledger. Retained entries
// keep their exact selector, mark, table and priority.
func(r Record)PartialRemovalDeletes()(out kernelrules.Ledger,err error){
 diff:=func(a,b []kernelrules.Rule)([]kernelrules.Rule,error){
  old,keep:=map[kernelrules.Rule]bool{},map[kernelrules.Rule]bool{}
  last:=0;for _,v:=range a{if v.Priority<=last{return nil,fmt.Errorf("noncanonical prior rule order")};old[v]=true;last=v.Priority}
  last=0;for _,v:=range b{if !old[v]||v.Priority<=last{return nil,fmt.Errorf("partial removal rule addition, replacement or order")};keep[v]=true;last=v.Priority}
  var out []kernelrules.Rule;for _,v:=range a{if !keep[v]{out=append(out,v)}}
  return out,nil
 }
 out.IPv4,err=diff(r.Before.IPv4,r.After.IPv4);if err!=nil{return out,err}
 out.IPv6,err=diff(r.Before.IPv6,r.After.IPv6);return out,err
}
func(r Record)validatePartialScope()error{
 old:=map[string]routing.Assignment{};macs:=map[string]bool{}
 check:=func(a routing.Assignment)error{
  ip,e:=netip.ParseAddr(a.IP);m,me:=net.ParseMAC(a.MAC)
  if e!=nil||!ip.Is4()||ip.String()!=a.IP||me!=nil||len(m)!=6||strings.ToUpper(m.String())!=a.MAC{return fmt.Errorf("invalid partial removal identity")}
  return nil
 }
 for _,v:=range r.Transition.Previous{if e:=check(v);e!=nil{return e};if old[v.IP].IP!=""||macs[v.MAC]{return fmt.Errorf("duplicate prior identity")};old[v.IP]=v;macs[v.MAC]=true}
 keep:=map[string]bool{}
 for _,v:=range r.Transition.Desired{if old[v.IP]!=v||keep[v.IP]{return fmt.Errorf("partial removal retained assignment changed")};keep[v.IP]=true}
 if len(keep)==0||len(keep)>=len(old){return fmt.Errorf("strict retained subset required")}
 ledgers:=func(as []routing.Assignment,l kernelrules.Ledger)error{
  ips:=map[string]string{};six:=map[int]kernelrules.Rule{}
  for _,v:=range as{
   table:=v.Destination;n:=0
   if table=="wan"{table="main";n=6}else if len(table)==4&&strings.HasPrefix(table,"wgc")&&table[3]>='1'&&table[3]<='5'{n=int(table[3]-'0')}
   if n==0{return fmt.Errorf("invalid partial destination")}
   ips[v.IP]=table;six[12100+n]=kernelrules.Rule{Family:kernelrules.V6,Priority:12100+n,Source:"all",Mark:n*0x10000,Table:table}
  }
  if len(six)!=len(l.IPv6){return fmt.Errorf("partial IPv6 coverage mismatch")}
  for _,v:=range l.IPv6{if six[v.Priority]!=v{return fmt.Errorf("partial IPv6 destination mismatch")}}
  for _,v:=range l.IPv4{if ips[v.Source]!=v.Table{return fmt.Errorf("partial IPv4 overlay mismatch")}}
  return nil
 }
 if e:=ledgers(r.Transition.Previous,r.Before);e!=nil{return e}
 if e:=ledgers(r.Transition.Desired,r.After);e!=nil{return e}
 del,e:=r.PartialRemovalDeletes();if e!=nil{return e}
 for _,v:=range del.IPv4{if keep[v.Source]{return fmt.Errorf("retained overlay deleted")}}
 owned:=map[string]bool{};for _,v:=range del.IPv4{owned[v.Source]=true}
 mode:=RetirementRestorable;var affected []string
 for ip,v:=range old{if !keep[ip]{affected=append(affected,v.MAC);if !owned[ip]{mode=RetirementForwardOnly}}}
 sort.Strings(affected)
 if mode!=r.PartialRemoval.Mode||!reflect.DeepEqual(affected,r.Firewall.After.AffectedMACs){return fmt.Errorf("partial removal mode or guard scope mismatch")}
 return nil
}

func(r Record)validatePartialRemoval()error{
 if strings.HasPrefix(r.Phase,"partial_")!=(r.PartialRemoval!=nil){return fmt.Errorf("partial removal phase/payload mismatch")}
 v:=r.PartialRemoval;if v==nil{return nil}
 if r.Activation!=nil||r.Retirement!=nil||r.Forward!=nil||r.Repair!=nil||r.InitialAbort!=nil||len(r.Cancellation)!=0||r.Result!=nil||r.Identity==nil||r.Identity.BeforeAbsent||r.Identity.BeforeDigest==r.Identity.AfterDigest||r.Transition.PreviousIntentFingerprint==""||r.Firewall==nil{return fmt.Errorf("incomplete partial removal evidence")}
 if len(r.Firewall.Before)!=3||len(r.Firewall.After.Final)!=3||len(r.Firewall.After.Temporary)!=2{return fmt.Errorf("incomplete partial removal chain scope")}
 for i,a:=range r.Firewall.Before{b:=r.Firewall.After.Final[i];if a.Binary!=b.Binary||a.Table!=b.Table||a.Parent!=b.Parent{return fmt.Errorf("partial removal shadow pair mismatch")}}
 x,e:=compactDigest(v.Before);if e!=nil{return e};y,e:=compactDigest(v.After);if e!=nil{return e}
 if x!=r.Identity.BeforeDigest||y!=r.Identity.AfterDigest{return fmt.Errorf("partial removal digest mismatch")}
 if e=r.validatePartialScope();e!=nil{return e}
 if strings.HasPrefix(r.Phase,"partial_reverse_")!=(v.Reverse!=nil){return fmt.Errorf("partial reverse phase/payload mismatch")}
 if v.Reverse!=nil{return r.validatePartialReverse()}
 return r.validatePartialReceipts()
}
func(r Record)validatePartialReceipts()error{
 v:=r.PartialRemoval
 // Each phase is an ordered prefix with at most one started operation.
 // Swap is deliberately new-before-old for each corresponding parent.
 phases:=[]string{"partial_prepare","partial_guard","partial_swap","partial_rules","partial_verify","partial_persist","partial_release","partial_cleanup"}
 phase:=-1;for i,p:=range phases{if r.Phase==p{phase=i}}
 if phase<0{return fmt.Errorf("unknown partial phase")}
 if phase>0{if len(r.Stages)!=5{return fmt.Errorf("partial stages incomplete")};for _,s:=range r.Stages{if s.Status!="created_complete"{return fmt.Errorf("unconfirmed partial stage")}}}
 type operation struct{name,done string}
 var guard,swap,rules,release,cleanup []operation
 for _,c:=range r.Firewall.After.Temporary{guard=append(guard,operation{c.Name,"attached"});release=append(release,operation{c.Name,"released"})}
 for i,c:=range r.Firewall.After.Final{swap=append(swap,operation{c.Name,"attached"},operation{r.Firewall.Before[i].Name,"detached"})}
 del,e:=r.PartialRemovalDeletes();if e!=nil{return e}
 for _,d:=range append(append([]kernelrules.Rule{},del.IPv4...),del.IPv6...){rules=append(rules,operation{partialRuleName(d),"deleted"})}
 for _,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),r.Firewall.After.Temporary...){cleanup=append(cleanup,operation{c.Name,"removed"})}
 for _,g:=range []struct{index int;got []StageEvidence;want []operation}{{1,v.Guards,guard},{2,v.Swap,swap},{3,v.Rules,rules},{6,v.Released,release},{7,v.Removed,cleanup}}{
  if len(g.got)>len(g.want)||phase<g.index&&len(g.got)!=0||phase>g.index&&len(g.got)!=len(g.want){return fmt.Errorf("partial receipt phase or count mismatch")}
  for i,s:=range g.got{w:=g.want[i];if s.Name!=w.name||(s.Status!=w.done&&s.Status!="started")||s.Status=="started"&&(i<len(g.got)-1||phase>g.index){return fmt.Errorf("invalid ordered partial receipt")}}
 }
 return nil
}
