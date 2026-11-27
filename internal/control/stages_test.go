package control

import(
 "context"
 "fmt"
 "path/filepath"
 "testing"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
)
type tableFixture struct{raw string}
func(f tableFixture)Run(_ context.Context,_ string,_ ...string)(string,error){if f.raw==""{return "",fmt.Errorf("unreadable")};return f.raw,nil}
func TestCreationEvidenceDoesNotAdoptUnconfirmedChain(t *testing.T){
 a:=firewall.Chain{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4FA"}
 b:=firewall.Chain{Binary:"iptables",Table:"filter",Parent:"FORWARD",Name:"NX4TX"}
 r:=Record{Schema:Schema,Phase:"prepare",UpdatedUnix:1,Transition:routing.Transition{IntentFingerprint:"fixture"},Firewall:&FirewallRecord{After:firewall.Plan{Final:[]firewall.Chain{a},Temporary:[]firewall.Chain{b}}}}
 s:=Store{Path:filepath.Join(t.TempDir(),"private","transaction")}
 if err:=r.updateStage(b,"started");err==nil{t.Fatal("out of order stage")}
 if err:=r.updateStage(a,"started");err!=nil{t.Fatal(err)}
 if err:=s.Save(r);err!=nil{t.Fatal(err)}
 saved,err:=s.Load();if err!=nil{t.Fatal(err)}
 d:=firewall.Driver{Runner:tableFixture{"-P FORWARD ACCEPT\n-N NX4FA\n"}}
 v:=saved.AssessChains(context.Background(),d)
 if len(v)!=2||v[0].Assessment!="ownership_unconfirmed"||v[1].Assessment!="absent"{t.Fatalf("%+v",v)}
 if err=r.updateStage(a,"created_complete");err!=nil{t.Fatal(err)}
 v=r.AssessChains(context.Background(),d);if v[0].Assessment!="recorded_exact_detached"{t.Fatalf("%+v",v)}
 if err=r.updateStage(b,"started");err!=nil{t.Fatal(err)}
 if err=r.updateStage(b,"created_partial");err!=nil{t.Fatal(err)}
 if err=r.updateStage(b,"started");err==nil{t.Fatal("restarted stage")}
}
