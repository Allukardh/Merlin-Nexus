package cycle

import (
 "context"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// PartialLifecycleDiagnostic lists eligible specialist inspections,
// never an execution action. Structural evidence is not route proof.
type PartialLifecycleDiagnostic struct {
 Phase string `json:"phase"`
 Mode RetirementMode `json:"mode"`
 CommittedSide string `json:"committed_side"`
 JournalFingerprint string `json:"journal_fingerprint"`
 Inspections []string `json:"inspections"`
 Stage control.PartialRemovalStageInspection `json:"stage"`
 StructuralComplete bool `json:"structural_complete"`
 ApplyEnabled bool `json:"apply_enabled"`
}

// Called under the common lifecycle lock after the native audit.
// Keep all pending partial transactions blocked for ordinary dispatch.
func inspectPartialLifecycle(ctx context.Context,runner systemio.Runner,p config.AdaptiveProfile,boot string,prior *runtime.Record,r control.Record,s discovery.Snapshot,lan firewall.LAN,now int64,live kernelrules.Ledger,observed []firewall.Chain)(*PartialLifecycleDiagnostic,error){
 q,e:=DecodePartialRemoval(r);if e!=nil{return nil,e}
 fp,e:=p.Fingerprint();if e!=nil{return nil,e}
 if boot!=q.Before.BootID||q.Before.ProfileFingerprint!=fp||q.Before.Profile!=p.Name||now<q.After.CommittedUnix||!reflect.DeepEqual(lan,q.Before.LAN){return nil,fmt.Errorf("partial lifecycle boot/profile/clock/LAN changed")}
 side,e:=partialRemovalCommittedSide(r,prior);if e!=nil{return nil,e}
 x,e:=control.RecordFingerprint(r);if e!=nil{return nil,e}
 var stage control.PartialRemovalStageInspection
 var choices []string
 if r.PartialRemoval.Reverse!=nil{
  if side!="before"{return nil,fmt.Errorf("partial reverse requires prior committed side")}
  stage,e=control.InspectPendingPartialReverseStage(ctx,runner,r)
  choices=[]string{"inspect_reverse_resume"}
 }else{
  stage,e=control.InspectPartialRemovalStage(ctx,runner,r)
  choices=[]string{"inspect_forward"}
  if side=="before"{
   if _,pe:=control.PlanPartialReverse(r,r.Identity.BeforeDigest);pe==nil{choices=append(choices,"inspect_reverse_start")}
  }
 }
 if e!=nil{return nil,e}
 if !reflect.DeepEqual(stage.Plan.Ledger,live)||!reflect.DeepEqual(stage.Plan.Observed,observed){return nil,fmt.Errorf("partial lifecycle structural evidence changed")}
 if e=partialRemovalNativeScope(q,s,now,stage.Plan.Ledger);e!=nil{return nil,e}
 if e=ctx.Err();e!=nil{return nil,e}
 return &PartialLifecycleDiagnostic{Phase:r.Phase,Mode:q.Scope.Mode,CommittedSide:side,JournalFingerprint:x,Inspections:choices,Stage:stage,StructuralComplete:true},nil
}
