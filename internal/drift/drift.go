// Package drift classifies missing and conflicting policy without writing.
package drift
import(
 "context"
 "fmt"
 "sort"
 "strings"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type ChainStatus struct{
 Name string `json:"name"`
 Status string `json:"status"`
 Issue string `json:"issue,omitempty"`
}
type Report struct{
 Classification string `json:"classification"`
 MissingRules []kernelrules.Rule `json:"missing_rules,omitempty"`
 ForeignRules []kernelrules.Rule `json:"foreign_rules,omitempty"`
 Chains []ChainStatus `json:"chains,omitempty"`
 Issues []string `json:"issues,omitempty"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func Read(ctx context.Context,r systemio.Runner,want kernelrules.Ledger,chains []firewall.Chain)Report{
 out:=Report{Classification:"intact"}
 block:=func(s string){out.Classification="conflict_or_unknown";out.Issues=append(out.Issues,s)}
 missing:=func(){if out.Classification=="intact"{out.Classification="missing_or_detached"}}
 if r==nil{block("missing runner");return out}
 if e:=want.Validate();e!=nil{block(e.Error());return out}
 for _,v:=range []struct{f kernelrules.Family;rules []kernelrules.Rule}{{kernelrules.V4,want.IPv4},{kernelrules.V6,want.IPv6}}{
  raw,e:=r.Run(ctx,"ip",string(v.f),"rule","show");if e!=nil{block(e.Error());continue}
  got,e:=kernelrules.ParseReserved(v.f,raw);if e!=nil{block(e.Error());continue}
  expected:=map[int]kernelrules.Rule{};for _,x:=range v.rules{expected[x.Priority]=x}
  observed:=map[int]kernelrules.Rule{}
  for _,x:=range got{
   observed[x.Priority]=x
   if expected[x.Priority]!=x{out.ForeignRules=append(out.ForeignRules,x);block(fmt.Sprintf("unknown reserved rule %s/%d",v.f,x.Priority))}
  }
  for _,x:=range v.rules{if observed[x.Priority]!=x{out.MissingRules=append(out.MissingRules,x);missing()}}
 }
 known:=map[string]bool{}
 d:=firewall.Driver{Runner:r}
 for _,c:=range chains{
  key:=c.Binary+"/"+c.Table+"/"+c.Name
  if known[key]{block("duplicate committed chain "+key);continue};known[key]=true
  s:=ChainStatus{Name:c.Name}
  o,e:=d.Inspect(ctx,c)
  switch{
  case e!=nil:s.Status="foreign_or_unreadable";s.Issue=e.Error();block(c.Name+": "+e.Error())
  case !o.Exists:s.Status="missing";missing()
  case !o.Complete:s.Status="partial";block("partial active specification "+c.Name)
  case !o.Attached:s.Status="detached";missing()
  case !o.First:s.Status="reordered";block("unexpected jump order "+c.Name)
  default:s.Status="intact"
  }
  out.Chains=append(out.Chains,s)
 }
 for _,v:=range [][2]string{{"iptables","filter"},{"ip6tables","filter"},{"ip6tables","mangle"}}{
  raw,e:=r.Run(ctx,v[0],"-t",v[1],"-S")
  if e!=nil||strings.TrimSpace(raw)==""{block("unreadable "+v[0]+"/"+v[1]);continue}
  for _,line:=range strings.Split(raw,"\n"){
   f:=strings.Fields(line)
   if len(f)==2&&f[0]=="-N"&&strings.HasPrefix(f[1],"NX")&&!known[v[0]+"/"+v[1]+"/"+f[1]]{block("unregistered Nexus chain "+f[1])}
  }
 }
 if e:=ctx.Err();e!=nil{block(e.Error())}
 sort.Strings(out.Issues)
 return out
}
