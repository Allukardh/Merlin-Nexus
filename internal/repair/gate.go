// Package repair reconnects missing committed policy after native rebuild.
// It does not run ranking, change committed state or expose a preview CLI.
package repair
import(
 "context"
 "fmt"
 "reflect"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)
type Gate struct{
 Runner systemio.Runner
 Files systemio.FileReader
 Store runtime.Store
 Hooks string
 Clock func()time.Time
}
func(g Gate)load()(*runtime.Record,error){
 if g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""{return nil,fmt.Errorf("incomplete repair adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return nil,e}
 s,e:=g.Store.Load(boot);if e!=nil{return nil,e}
 if s==nil||s.Kernel.Slot==""||s.CommittedUnix>g.Clock().Unix(){return nil,fmt.Errorf("no current established state")}
 return s,nil
}
func(g Gate)Desired(ctx context.Context)(control.RepairSpec,error){
 var out control.RepairSpec
 if e:=ctx.Err();e!=nil{return out,e}
 s,e:=g.load();if e!=nil{return out,e}
 digest,e:=runtime.Digest(*s);if e!=nil{return out,e}
 p,e:=firewall.Build(routing.KernelProjection{},s.Projection,s.LAN,s.Kernel.Slot);if e!=nil{return out,e}
 if !reflect.DeepEqual(p.Final,s.Kernel.Chains){return out,fmt.Errorf("noncanonical repair chains")}
 return control.RepairSpec{Identity:control.RecoveryIdentity{BootID:s.BootID,BeforeDigest:digest,AfterDigest:digest},Intent:s.IntentFingerprint,Assignments:s.Kernel.Assignments,Ledger:s.Kernel.Ledger,Final:p.Final,Temporary:p.Temporary},nil
}
func(g Gate)Audit(ctx context.Context,want control.RepairSpec,live kernelrules.Ledger,chains []firewall.Chain)error{
 current,e:=g.Desired(ctx);if e!=nil{return e}
 if !reflect.DeepEqual(current,want){return fmt.Errorf("committed repair state changed")}
 st,e:=g.load();if e!=nil{return e}
 s:=discovery.Read(ctx,g.Runner,g.Files,g.Clock().Unix())
 if !s.ObservationComplete||s.IntentFingerprint!=want.Intent{return fmt.Errorf("current intent or discovery changed")}
 for _,t:=range st.Projection.IPv6Targets{if t.Destination=="wan"&&(t.Egress!=s.WAN6.Interface||st.Projection.IPv4ExpectedEgress[t.IPv4]!=s.WAN4.Interface){return fmt.Errorf("committed WAN interface changed; explicit reconciliation required")}}
 a:=preflight.Audit(ctx,g.Runner,s,live,chains)
 if !a.Ready||!reflect.DeepEqual(st.LAN,a.LAN){return fmt.Errorf("native repair audit: %v",a.Issues)}
 if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 return nil
}
func(g Gate)Repair(ctx context.Context,c control.Controller)(control.RepairResult,error){return c.Repair(ctx,g.Runner,g)}

func(g Gate)Resume(ctx context.Context,c control.Controller)(control.RepairResult,error){return c.ResumeRepair(ctx,g.Runner,g)}

func(g Gate)ResumeObserved(ctx context.Context,c control.Controller,digest string)(control.RepairResult,error){return c.ResumeRepairObserved(ctx,g.Runner,g,digest)}
