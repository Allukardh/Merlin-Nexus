package cycle

import(
 "reflect"
 "sort"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

func TestPartialRemovalLedgerRetainedRulesMandatory(t *testing.T){
 _,p,a,s:=partialPlanningFixture(t,"wgc2","wgc2","wgc3","wgc1","wgc3")
 q,e:=PreparePartialRemoval(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
 v,e:=InspectPartialRemovalLedger(q,a.Kernel.Ledger)
 if e!=nil||!v.BeforeExact||v.AfterExact||v.ApplyEnabled||!reflect.DeepEqual(v.Remaining,q.Delete){t.Fatal(v,e)}
 v,e=InspectPartialRemovalLedger(q,q.After.Kernel.Ledger)
 if e!=nil||v.BeforeExact||!v.AfterExact||!reflect.DeepEqual(v.Missing,q.Delete){t.Fatal(v,e)}
 live:=kernelrules.Ledger{IPv4:append([]kernelrules.Rule(nil),q.After.Kernel.Ledger.IPv4...),IPv6:append([]kernelrules.Rule(nil),a.Kernel.Ledger.IPv6...)}
 v,e=InspectPartialRemovalLedger(q,live)
 if e!=nil||v.BeforeExact||v.AfterExact||len(v.Missing.IPv4)!=1||len(v.Remaining.IPv6)!=1{t.Fatal(v,e)}
 refuse:=func(l kernelrules.Ledger){t.Helper();v,e:=InspectPartialRemovalLedger(q,l);if e==nil||v.BeforeExact||v.AfterExact||v.ApplyEnabled{t.Fatal(l,v,e)}}
 bad:=live;bad.IPv4=nil;refuse(bad)
 bad=live;bad.IPv6=append([]kernelrules.Rule(nil),q.Delete.IPv6...);refuse(bad)
 bad=live;bad.IPv6=append(append([]kernelrules.Rule(nil),live.IPv6...),kernelrules.Rule{Family:kernelrules.V6,Priority:12105,Source:"all",Mark:0x50000,Table:"wgc5"});refuse(bad)
 bad=live;bad.IPv4=append([]kernelrules.Rule(nil),live.IPv4...);bad.IPv4[0].Table="wgc5";refuse(bad)
 bad=live;bad.IPv6=append([]kernelrules.Rule(nil),live.IPv6...);sort.Slice(bad.IPv6,func(i,j int)bool{return bad.IPv6[i].Priority>bad.IPv6[j].Priority});refuse(bad)
}

func TestPartialRemovalLedgerIdenticalSharedNativeRules(t *testing.T){
 _,p,a,s:=partialPlanningFixture(t,"wgc1","wgc1","wgc1","wgc1","wgc1")
 q,e:=PreparePartialRemoval(p,integrationBoot,a,s,a.LAN,1600);if e!=nil{t.Fatal(e)}
 v,e:=InspectPartialRemovalLedger(q,a.Kernel.Ledger)
 if e!=nil||!v.BeforeExact||!v.AfterExact||v.ApplyEnabled||len(v.Remaining.IPv6)!=0||len(v.Missing.IPv6)!=0{t.Fatal(v,e)}
 if _,e=InspectPartialRemovalLedger(q,kernelrules.Ledger{});e==nil{t.Fatal("shared rule missing accepted")}
}
