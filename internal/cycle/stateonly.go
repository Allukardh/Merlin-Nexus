package cycle

import(
 "context"
 "errors"
 "fmt"
 "reflect"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelbackend"
 "github.com/Allukardh/Merlin-Nexus/internal/observer"
 "github.com/Allukardh/Merlin-Nexus/internal/routing"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
)
type unchangedGate interface{
 PreflightUnchanged(context.Context,routing.Transition)error
 Verify(context.Context,kernelbackend.State)error
 Persist(context.Context,kernelbackend.State)error
}
// CommitStateOnly is deliberately separate from the guarded backend. Only
// the counters and sample timestamp change, never the rule/chain ledger.
// The real observer must be bound to the exact records being committed.
func CommitStateOnly(ctx context.Context,c control.Controller,o *observer.Observer,p Prepared)error{
 if o==nil||p.After==nil||!reflect.DeepEqual(o.Before,p.Before)||!reflect.DeepEqual(o.After,*p.After){return fmt.Errorf("observer does not match prepared state")}
 return commitStateOnly(ctx,c,o,p)
}
func commitStateOnly(ctx context.Context,c control.Controller,o unchangedGate,p Prepared)(err error){
 if o==nil||p.Action!="state_only"||p.After==nil{return fmt.Errorf("not an evaluation-only cycle")}
 if e:=p.Before.Validate();e!=nil{return e};if e:=p.After.Validate();e!=nil{return e}
 if !reflect.DeepEqual(p.Before.Kernel,p.After.Kernel)||!reflect.DeepEqual(p.Before.Projection,p.After.Projection)||
 !reflect.DeepEqual(p.Before.LAN,p.After.LAN)||p.Before.BootID!=p.After.BootID||p.Before.IntentFingerprint!=p.After.IntentFingerprint||
 p.Before.Profile!=p.After.Profile||(p.Before.ProfileFingerprint!=""&&p.Before.ProfileFingerprint!=p.After.ProfileFingerprint)||
 (p.Before.Preferred!=nil&&!reflect.DeepEqual(p.Before.Preferred,p.After.Preferred))||p.After.LastSampleUnix<=p.Before.LastSampleUnix{return fmt.Errorf("state-only policy differs or sample was replayed")}
 lock,e:=runlock.Acquire(c.LockPath);if e!=nil{return e}
 defer func(){err=errors.Join(err,lock.Release())}()
 j,e:=c.Journal.Load();if e!=nil{return errors.Join(control.ErrRecoveryRequired,e)}
 if j!=nil{return control.ErrRecoveryRequired}
 t:=routing.Transition{IntentFingerprint:p.After.IntentFingerprint,Previous:p.Before.Kernel.Assignments,Desired:p.After.Kernel.Assignments}
 if e=o.PreflightUnchanged(ctx,t);e!=nil{return e}
 if e=o.Verify(ctx,p.After.Kernel);e!=nil{return e}
 return o.Persist(ctx,p.After.Kernel)
}
