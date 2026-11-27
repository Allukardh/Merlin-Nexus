package orchestrator
import("context";"strings";"testing";"github.com/Allukardh/Merlin-Nexus/internal/cycle")
func TestAdapterRefusesUnwiredOrInconsistentActionBeforeInspection(t *testing.T){
 for _,tc:=range []struct{action,proposal string;sample bool;want string}{
  {"plan_bootstrap","plan_bootstrap",false,"sample requirement"},
  {"plan_intent","plan_intent",false,"sample requirement"},
  {"repair","plan_cycle",false,"differs"},
  {"plan_activation","plan_activation",false,"sample requirement"},
  {"repair","repair",true,"sample requirement"},
  {"plan_expanded_retirement","plan_expanded_retirement",true,"sample requirement"},
  {"repair","blocked",false,"differs"},
  {"recover_initial_abort","recover_initial_abort",true,"pending recovery observation required"},
 }{
  v:=Work{Action:tc.action,NeedsSample:tc.sample,Inspection:cycle.LifecycleInspection{Proposal:cycle.LifecycleProposal{Action:tc.proposal}}}
  out,e:=(Adapter{}).Dispatch(context.Background(),v);if e==nil||!strings.Contains(e.Error(),tc.want)||out.Complete{t.Fatalf("%+v %+v %v",tc,out,e)}
 }
}

func TestAdapterRequiresObservedPendingIdentityForAllRecoveryActions(t *testing.T){
 for _,action:=range []string{"recover_bootstrap","recover_activation","recover_forward","recover_retirement","recover_retirement_rollback","recover_expanded_retirement","recover_expanded_retirement_rollback","recover_initial_abort_start","recover_initial_abort","recover_repair","recover_cycle","recover_intent"}{
  t.Run(action,func(t *testing.T){
   sample:=action=="recover_bootstrap"||action=="recover_activation"||action=="recover_forward"
   w:=Work{Action:action,NeedsSample:sample,Inspection:cycle.LifecycleInspection{Proposal:cycle.LifecycleProposal{Action:action},PendingPhase:"pending"}}
   out,e:=(Adapter{}).Dispatch(context.Background(),w)
   if e==nil||!strings.Contains(e.Error(),"pending recovery observation required")||out.Complete{t.Fatal(out,e)}
  })
 }
}
