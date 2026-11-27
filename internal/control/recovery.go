package control

import(
 "context"
 "errors"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/runlock"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type RecoverySide string
const (
 BeforeSide RecoverySide="before"
 AfterSide RecoverySide="after"
)
type DetachedPlan struct{
 Side RecoverySide
 Active []firewall.Chain
 Remove []firewall.Chain
 Observed []firewall.Chain // exact current specs, including detached partial prefixes
 Ledger kernelrules.Ledger
}
type RecoveryResult struct{
 Side RecoverySide `json:"side,omitempty"`
 Removed []string `json:"removed,omitempty"`
 Cleared bool `json:"cleared"`
}
// RecoveryGate independently binds the journal to current boot, committed
// state and native intent. Both methods run under the shared control lock.
type RecoveryGate interface{
 Identify(context.Context,Record)(RecoverySide,error)
 VerifyNative(context.Context,Record,DetachedPlan)error
}
func(r Record) DetachedPlan(ctx context.Context,runner systemio.Runner,side RecoverySide)(DetachedPlan,error){
 p:=DetachedPlan{Side:side}
 if err:=r.Validate();err!=nil{return p,err}
 if r.Identity==nil||r.Firewall==nil||runner==nil{return p,fmt.Errorf("recovery identity and firewall record required")}
 switch r.Phase{
 case "begin","prepare","recheck":
  if side!=BeforeSide{return p,fmt.Errorf("pre-cutover phase requires prior state")}
 case "cleanup","finished":
 default:return p,fmt.Errorf("phase %s requires guarded recovery or operator review",r.Phase)
 }
 all,e:=r.plannedChains();if e!=nil{return p,e}
 if side==BeforeSide{
  p.Active=r.Firewall.Before;p.Ledger=r.Before
  if r.Identity.BeforeAbsent&&(len(p.Active)!=0||len(p.Ledger.IPv4)+len(p.Ledger.IPv6)!=0||len(r.Transition.Previous)!=0){return p,fmt.Errorf("inconsistent absent prior")}
 }else if side==AfterSide{
  p.Active=r.Firewall.After.Final;p.Ledger=r.After
 }else{return p,fmt.Errorf("unknown recovery side")}
 raw4,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return p,e}
 raw6,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return p,e}
 if e=p.Ledger.Verify(raw4,raw6);e!=nil{return p,e}
 d:=firewall.Driver{Runner:runner}
 active:=map[string]bool{}
 for _,c:=range p.Active{
  active[c.Name]=true
  o,e:=d.Inspect(ctx,c);if e!=nil{return p,e}
  if !o.Complete||!o.Attached||!o.First{return p,fmt.Errorf("active chain not intact: %s",c.Name)}
  p.Observed=append(p.Observed,c)
 }
 detached:=func(c firewall.Chain,confirmed bool)error{
  o,e:=d.Inspect(ctx,c);if e!=nil{return e}
  if o.Attached{return fmt.Errorf("unexpected active or temporary chain %s",c.Name)}
  if !o.Exists{return nil}
  if !confirmed{return fmt.Errorf("unconfirmed chain creation %s",c.Name)}
  // Exact prefix is sufficient for detached, confirmed objects. Audit
  // receives only that prefix; deletion still uses the full known spec.
  observed:=c;observed.Rules=c.Rules[:o.PrefixLength]
  p.Observed=append(p.Observed,observed)
  p.Remove=append(p.Remove,c)
  return nil
 }
 for i,c:=range all{
  confirmed:=i<len(r.Stages)&&(r.Stages[i].Status=="created_complete"||r.Stages[i].Status=="created_partial")
  if active[c.Name]{
   if !confirmed||r.Stages[i].Status!="created_complete"{return p,fmt.Errorf("active new chain creation unconfirmed")}
   continue
  }
  if e=detached(c,confirmed);e!=nil{return p,e}
 }
 for _,c:=range r.Firewall.Before{
  if !active[c.Name]{if e=detached(c,true);e!=nil{return p,e}}
 }
 return p,nil
}
// RecoverDetached handles only phases where the active policy is already
// coherent. It never changes a policy rule, attaches/detaches a jump, or
// releases a guard. Any uncertainty leaves the journal in place.
func(c Controller) RecoverDetached(ctx context.Context,runner systemio.Runner,gate RecoveryGate)(out RecoveryResult,err error){
 if runner==nil||gate==nil{return out,fmt.Errorf("recovery adapters required")}
 lock,err:=runlock.Acquire(c.LockPath);if err!=nil{return out,err}
 defer func(){err=errors.Join(err,lock.Release())}()
 rec,err:=c.Journal.Load();if err!=nil{return out,errors.Join(ErrRecoveryRequired,err)}
 if rec==nil{return out,nil}
 fail:=func(e error)(RecoveryResult,error){return out,errors.Join(ErrRecoveryRequired,e)}
 side,err:=gate.Identify(ctx,*rec);if err!=nil{return fail(err)}
 out.Side=side
 inspect:=func()(DetachedPlan,error){
  fresh,e:=gate.Identify(ctx,*rec);if e!=nil{return DetachedPlan{},e}
  if fresh!=side{return DetachedPlan{},fmt.Errorf("committed recovery side changed")}
  p,e:=rec.DetachedPlan(ctx,runner,side);if e!=nil{return p,e}
  return p,gate.VerifyNative(ctx,*rec,p)
 }
 d:=firewall.Driver{Runner:runner}
 // Revalidate all active/remaining objects before each detached removal.
 // A retry after partial cleanup is possible without inventing ownership.
 for{
  p,e:=inspect();if e!=nil{return fail(e)}
  if len(p.Remove)==0{break}
  target:=p.Remove[len(p.Remove)-1]
  if e=d.RemoveDetached(ctx,target);e!=nil{return fail(e)}
  out.Removed=append(out.Removed,target.Name)
 }
 if e:=ctx.Err();e!=nil{return fail(e)}
 if e:=c.Journal.clear();e!=nil{return fail(e)}
 out.Cleared=true
 return out,nil
}
