package control

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// GuardedInitialAbortPhase deliberately excludes prepare, partially
// installed guards and every persistence/release phase. A committed
// active record belongs to retirement, never initial-policy abort.
func GuardedInitialAbortPhase(phase string)bool{
 switch phase{
 case "activate_rules","activate_attach","activate_verify":return true
 default:return false
 }
}

type InitialAbortStageInspection struct{
 Plan DetachedPlan `json:"plan"`
 Chains map[string]firewall.Observation `json:"chains"`
}

// InspectInitialAbortStage only verifies the original activation shape.
// It recognizes a known partial IPv6 ledger in activate_rules and exact
// full ledger thereafter. Both guards must be complete and attached,
// either first or behind a canonical final filter. No writes or adoption.
func InspectInitialAbortStage(ctx context.Context,runner systemio.Runner,r Record)(InitialAbortStageInspection,error){
 if runner==nil||!GuardedInitialAbortPhase(r.Phase)||r.Activation==nil{return InitialAbortStageInspection{},fmt.Errorf("guarded initial abort requires eligible original activation phase")}
 if e:=r.Validate();e!=nil{return InitialAbortStageInspection{},e}
 if e:=ctx.Err();e!=nil{return InitialAbortStageInspection{},e}
 o,e:=observeActivation(ctx,runner,r);if e!=nil{return InitialAbortStageInspection{},e}
 for _,v:=range r.Firewall.After.Temporary{
  x:=o.chains[v.Name]
  if !x.Exists||!x.Complete||!x.Attached{return InitialAbortStageInspection{},fmt.Errorf("initial abort guard missing or incomplete")}
 }
 if e=ctx.Err();e!=nil{return InitialAbortStageInspection{},e}
 return InitialAbortStageInspection{Plan:o.plan,Chains:o.chains},nil
}
