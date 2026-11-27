package control

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/firewall"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
 "github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Only interrupted guarded phases with a still-exact, nonempty prior
// committed record are eligible. Bootstrap rollback is a distinct case.
func(r Record)canRollback()bool{
 if r.Identity==nil||r.Identity.BeforeAbsent{return false}
 switch r.Phase{
 case "ipv4","ipv6","verify","persist","restore","rollback_recovery":return true
 }
 return false
}
func knownSubset(f kernelrules.Family,raw string,a,b []kernelrules.Rule)([]kernelrules.Rule,error){
 got,e:=kernelrules.ParseReserved(f,raw);if e!=nil{return nil,e}
 known:=map[kernelrules.Rule]bool{}
 for _,v:=range a{known[v]=true};for _,v:=range b{known[v]=true}
 for _,v:=range got{if !known[v]{return nil,fmt.Errorf("unknown %s rule at %d",f,v.Priority)}}
 return got,nil
}
func(r Record)guardedPlan(ctx context.Context,runner systemio.Runner)(DetachedPlan,error){
 p:=DetachedPlan{Side:BeforeSide}
 if e:=r.Validate();e!=nil{return p,e}
 if !r.canRollback()||r.Firewall==nil||len(r.Firewall.Before)!=3||len(r.Firewall.After.Final)!=3||len(r.Firewall.After.Temporary)!=2{return p,fmt.Errorf("guarded rollback evidence incomplete")}
 all,e:=r.plannedChains();if e!=nil{return p,e}
 if len(r.Stages)!=len(all){return p,fmt.Errorf("incomplete stages")}
 for _,s:=range r.Stages{if s.Status!="created_complete"{return p,fmt.Errorf("unconfirmed stage %s",s.Name)}}
 raw4,e:=runner.Run(ctx,"ip","-4","rule","show");if e!=nil{return p,e}
 raw6,e:=runner.Run(ctx,"ip","-6","rule","show");if e!=nil{return p,e}
 p.Ledger.IPv4,e=knownSubset(kernelrules.V4,raw4,r.Before.IPv4,r.After.IPv4);if e!=nil{return p,e}
 p.Ledger.IPv6,e=knownSubset(kernelrules.V6,raw6,r.Before.IPv6,r.After.IPv6);if e!=nil{return p,e}
 d:=firewall.Driver{Runner:runner}
 obs:=map[string]firewall.Observation{}
 for _,c:=range append(append([]firewall.Chain{},r.Firewall.Before...),all...){
  o,e:=d.Inspect(ctx,c);if e!=nil{return p,e}
  if !o.Complete{return p,fmt.Errorf("missing or partial chain %s",c.Name)}
  obs[c.Name]=o;p.Observed=append(p.Observed,c)
 }
 for i,c:=range r.Firewall.After.Temporary{
  o:=obs[c.Name]
  old,next:=r.Firewall.Before[i],r.Firewall.After.Final[i]
  if c.Parent!=old.Parent||c.Parent!=next.Parent||c.Table!=old.Table||c.Table!=next.Table||c.Binary!=old.Binary||c.Binary!=next.Binary{return p,fmt.Errorf("guard scope mismatch")}
  if !o.Attached||o.Position<1||o.Position>2{return p,fmt.Errorf("temporary guard not safely attached: %s",c.Name)}
  if o.Position==2&&!obs[old.Name].First&&!obs[next.Name].First{return p,fmt.Errorf("unknown rule precedes guard %s",c.Name)}
 }
 return p,nil
}

// rollbackGuarded restores the exact previously committed policy, not
// reachability of the prior tunnel. It runs under the caller's shared lock.
// The journal stays in rollback_recovery until every prior rule and active
// chain has been verified; a subsequent call can resume known subsets.
func(c Controller)rollbackGuarded(ctx context.Context,runner systemio.Runner,gate RecoveryGate,r *Record)error{
 inspect:=func()error{
  side,e:=gate.Identify(ctx,*r);if e!=nil{return e}
  if side!=BeforeSide{return fmt.Errorf("prior committed side changed")}
  p,e:=r.guardedPlan(ctx,runner);if e!=nil{return e}
  return gate.VerifyNative(ctx,*r,p)
 }
 if e:=inspect();e!=nil{return e}
 r.Phase="rollback_recovery"
 if e:=c.Journal.Save(*r);e!=nil{return e}
 for _,v:=range []struct{f kernelrules.Family;next,old []kernelrules.Rule}{{kernelrules.V4,r.After.IPv4,r.Before.IPv4},{kernelrules.V6,r.After.IPv6,r.Before.IPv6}}{
  if e:=inspect();e!=nil{return e}
  if e:=kernelrules.Recover(ctx,runner,v.f,v.next,v.old);e!=nil{return e}
 }
 d:=firewall.Driver{Runner:runner}
 for i,next:=range r.Firewall.After.Final{
  if e:=inspect();e!=nil{return e}
  if e:=d.Detach(ctx,next);e!=nil{return e}
  if e:=inspect();e!=nil{return e}
  old:=r.Firewall.Before[i]
  o,e:=d.Inspect(ctx,old);if e!=nil{return e}
  if !o.First{
   if e=d.Detach(ctx,old);e!=nil{return e}
   if e=inspect();e!=nil{return e}
   if e=d.AttachFirst(ctx,old);e!=nil{return e}
  }
 }
 if e:=inspect();e!=nil{return e}
 // Prove the release preconditions before changing the persisted phase.
 candidate:=*r;candidate.Phase="rollback_unguard"
 p,e:=candidate.recoveryPlan(ctx,runner,BeforeSide,true);if e!=nil{return e}
 if e=gate.VerifyNative(ctx,candidate,p);e!=nil{return e}
 if e=c.Journal.Save(candidate);e!=nil{return e}
 *r=candidate
 return nil
}
