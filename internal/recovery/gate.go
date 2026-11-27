// Package recovery binds detached cleanup to real read-only observations.
// No preview CLI invokes the mutating cleanup.
package recovery
import(
 "context"
 "fmt"
 "reflect"
 "time"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/discovery"
 "github.com/Allukardh/Merlin-Nexus/internal/doctor"
 "github.com/Allukardh/Merlin-Nexus/internal/preflight"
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
func(g Gate)Identify(ctx context.Context,r control.Record)(control.RecoverySide,error){
 if e:=ctx.Err();e!=nil{return "",e}
 if r.Identity==nil||r.Firewall==nil||g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""{return "",fmt.Errorf("missing recovery identity or adapters")}
 boot,e:=runtime.BootID(g.Files);if e!=nil{return "",e}
 if boot!=r.Identity.BootID{return "",runtime.ErrDifferentBoot}
 st,e:=g.Store.Load(boot);if e!=nil{return "",e}
 if st==nil{
  if r.Identity.BeforeAbsent{return control.BeforeSide,nil}
  return "",fmt.Errorf("committed recovery state missing")
 }
 if st.IntentFingerprint!=r.Transition.IntentFingerprint||st.CommittedUnix>g.Clock().Unix(){return "",fmt.Errorf("committed identity or clock mismatch")}
 hash,e:=runtime.Digest(*st);if e!=nil{return "",e}
 if !r.Identity.BeforeAbsent&&hash==r.Identity.BeforeDigest&&reflect.DeepEqual(st.Kernel.Ledger,r.Before)&&reflect.DeepEqual(st.Kernel.Chains,r.Firewall.Before)&&reflect.DeepEqual(st.Kernel.Assignments,r.Transition.Previous){return control.BeforeSide,nil}
 if hash==r.Identity.AfterDigest&&reflect.DeepEqual(st.Kernel.Ledger,r.After)&&reflect.DeepEqual(st.Kernel.Chains,r.Firewall.After.Final)&&reflect.DeepEqual(st.Kernel.Assignments,r.Transition.Desired){return control.AfterSide,nil}
 return "",fmt.Errorf("committed record is not an exact journal side")
}
func(g Gate)VerifyNative(ctx context.Context,r control.Record,p control.DetachedPlan)error{
 s:=discovery.Read(ctx,g.Runner,g.Files,g.Clock().Unix())
 if !s.ObservationComplete||s.IntentFingerprint!=r.Transition.IntentFingerprint{return fmt.Errorf("current intent/discovery changed")}
 audit:=preflight.Audit(ctx,g.Runner,s,p.Ledger,p.Observed)
 if !audit.Ready{return fmt.Errorf("native recovery audit: %v",audit.Issues)}
 if v:=doctor.LegacyHooks(g.Files,g.Hooks);len(v)!=0{return fmt.Errorf("legacy hooks: %v",v)}
 st,e:=g.Store.Load(r.Identity.BootID);if e!=nil{return e}
 if st!=nil&&!reflect.DeepEqual(st.LAN,audit.LAN){return fmt.Errorf("connected scope changed")}
 side,e:=g.Identify(ctx,r);if e!=nil{return e}
 if side!=p.Side{return fmt.Errorf("recovery identity changed during audit")}
 return nil
}
func(g Gate)Recover(ctx context.Context,c control.Controller)(control.RecoveryResult,error){
 return c.RecoverCommitted(ctx,g.Runner,g)
}

func(g Gate)RecoverObserved(ctx context.Context,c control.Controller,digest string)(control.RecoveryResult,error){return c.RecoverCommittedObserved(ctx,g.Runner,g,digest)}
