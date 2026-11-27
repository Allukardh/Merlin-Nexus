package cycle

import(
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/inventory"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)
// IdleReleasePlan describes a possible last-host retirement, never a
// kernel transaction. The temporary protection is derived from the
// exact old projection; empty final chains must NOT be installed.
type IdleReleasePlan struct{
 Before runtime.Record `json:"before"`
 After runtime.Record `json:"after"`
 Temporary []firewall.Chain `json:"temporary"`
 AffectedMACs []string `json:"affected_macs"`
 ApplyEnabled bool `json:"apply_enabled"`
}
func PrepareIdleRelease(p config.AdaptiveProfile,boot string,prior runtime.Record,current discovery.Snapshot,lan firewall.LAN,now int64)(out IdleReleasePlan,err error){
 if e:=prior.Validate();e!=nil{return out,e}
 if prior.BootID!=boot{return out,runtime.ErrDifferentBoot}
 if prior.Idle||prior.Kernel.Slot==""||len(prior.Kernel.Assignments)!=1||prior.CommittedUnix>now||!freshIntent(current,now)||!reflect.DeepEqual(prior.LAN,lan){return out,fmt.Errorf("last-host release scope not verified")}
 if current.Inventory.IntentStatus!=inventory.IntentZero||len(current.Inventory.VPNRules)==0||len(current.Inventory.Hosts)!=0||current.IntentFingerprint==prior.IntentFingerprint{return out,fmt.Errorf("explicit changed zero selection required")}
 fp,e:=p.Fingerprint();if e!=nil{return out,e}
 if prior.ProfileFingerprint!=fp||prior.Profile!=p.Name{return out,fmt.Errorf("profile changed")}
 a:=prior.Kernel.Assignments[0]
 if e=nativeReturnCandidate(current,a,prior.Kernel.Ledger);e!=nil{return out,e}
 if e=nativeReturnScope(current,a,lan);e!=nil{return out,e}
 if e=prior.Kernel.Ledger.Verify(current.Rules4,current.Rules6);e!=nil{return out,e}
 plan,e:=firewall.Build(prior.Projection,routing.KernelProjection{},lan,prior.Kernel.Slot);if e!=nil{return out,e}
 next:=runtime.Record{Schema:runtime.Schema,BootID:boot,IntentFingerprint:current.IntentFingerprint,CommittedUnix:now,Profile:p.Name,ProfileFingerprint:fp,LAN:lan,Idle:true}
 if e=next.Validate();e!=nil{return out,e}
 out=IdleReleasePlan{Before:prior,After:next,Temporary:plan.Temporary,AffectedMACs:plan.AffectedMACs}
 return out,nil
}
