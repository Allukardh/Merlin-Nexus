package orchestrator
import("context";"strings";"testing";"github.com/Allukardh/Merlin-Nexus/internal/cycle")
func TestAdapterRefusesUnwiredOrInconsistentActionBeforeInspection(t *testing.T){
 for _,tc:=range []struct{action,proposal string;sample bool;want string}{
  {"plan_bootstrap","plan_bootstrap",false,"sample requirement"},
  {"plan_intent","plan_intent",false,"sample requirement"},
  {"repair","plan_cycle",false,"differs"},
  {"plan_activation","plan_activation",false,"sample requirement"},
  {"repair","repair",true,"sample requirement"},
  {"repair","blocked",false,"differs"},
 }{
  v:=Work{Action:tc.action,NeedsSample:tc.sample,Inspection:cycle.LifecycleInspection{Proposal:cycle.LifecycleProposal{Action:tc.proposal}}}
  out,e:=(Adapter{}).Dispatch(context.Background(),v);if e==nil||!strings.Contains(e.Error(),tc.want)||out.Complete{t.Fatalf("%+v %+v %v",tc,out,e)}
 }
}
