package cycle
import(
 "context"
 "strings"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/drift"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
)
func TestNativeRebuildDistinguishedFromForeignCollision(t *testing.T){
 ctx:=context.Background()
 f:=newRecoveryFixture(t);q,o:=f.bootstrap(t)
 req,e:=q.Request();if e!=nil{t.Fatal(e)}
 res,e:=kernelbackend.Run(ctx,f.ctl,f.k,firewall.Driver{Runner:f.k},o,req)
 if e!=nil||!res.Committed{t.Fatalf("%+v %v",res,e)}
 st,e:=f.store.Load(integrationBoot);if e!=nil||st==nil{t.Fatalf("%+v %v",st,e)}
 audit:=func()drift.Report{return drift.Read(ctx,f.k,st.Kernel.Ledger,st.Kernel.Chains)}
 if v:=audit();v.Classification!="intact"||v.ApplyEnabled{t.Fatalf("%+v",v)}
 for _,tab:=range f.k.tables{
  for n:=range tab.chains{if strings.HasPrefix(n,"NX"){delete(tab.chains,n)}}
  tab.chains[tab.parent]=[][]string{{"-j","NATIVE"}}
 }
 delete(f.k.rules["-6"],12101)
 n:=f.k.writes
 if v:=audit();v.Classification!="missing_or_detached"||len(v.MissingRules)!=1||len(v.Chains)!=3{t.Fatalf("%+v",v)}
 f.k.rules["-6"][12102]=[]string{"from","all","fwmark","0x20000/0xf0000","lookup","wgc2"}
 if v:=audit();v.Classification!="conflict_or_unknown"||len(v.ForeignRules)!=1{t.Fatalf("%+v",v)}
 delete(f.k.rules["-6"],12102)
 f.k.tables["iptables/filter"].chains["NX4FB"]=nil
 if v:=audit();v.Classification!="conflict_or_unknown"{t.Fatalf("%+v",v)}
 if f.k.writes!=n{t.Fatal("diagnostic mutated kernel")}
}
