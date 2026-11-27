package cycle

import (
 "context"
 "errors"
 "reflect"
 "testing"

 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
)

// A real simulated adaptive overlay on WGC2, plus a newly selected
// native WGC3 host, gives distinct prior marks. Removing the overlay
// host must retire its exclusive mark, not the retained WGC3 mark.
func TestPartialReverseExclusiveIPv6Mark(t *testing.T){
 ctx:=context.Background()
 for _,interrupt:=range []bool{false,true}{
  name:="complete";if interrupt{name="resume_after_ipv6_add"}
  t.Run(name,func(t *testing.T){
   f,files,g,p:=overlayIntentFixture(t)
   f.k.thirdTunnel=true
   const retained="<1>Other>192.0.2.11>>WGC3"
   files.raw=firstHost+retained
   f.k.nativeBase["192.0.2.10"]="wgc1";f.k.nativeBase["192.0.2.11"]="wgc3"
   s:=intentSample(t,f,p,1600)
   v,e:=g.Execute(ctx,f.ctl,p,s);if e!=nil||!v.Committed{t.Fatal(v,e)}
   prior,e:=f.store.Load(integrationBoot)
   if e!=nil||prior==nil||len(prior.Kernel.Ledger.IPv6)!=2||prior.Projection.IPv4Overrides["192.0.2.10"]!="wgc2"||prior.Kernel.Assignments[1].Destination!="wgc3"{t.Fatal(prior,e)}
   files.raw="<0>Online>192.0.2.10>>WGC1"+retained
   delete(f.k.nativeBase,"192.0.2.10");f.k.now=1900
   raw:=files.raw
   a,e:=g.InspectPartialRemoval(ctx,f.ctl,p)
   if e!=nil||a.Record==nil||a.Plan==nil{t.Fatal(a,e)}
   if a.Plan.Scope.Mode!=RetirementRestorable||len(a.Plan.Delete.IPv4)!=1||len(a.Plan.Delete.IPv6)!=1||a.Plan.Delete.IPv6[0].Table!="wgc2"||len(a.Plan.After.Kernel.Ledger.IPv6)!=1||a.Plan.After.Kernel.Ledger.IPv6[0].Table!="wgc3"{t.Fatal(a.Plan)}
   r:=&abortMutationRunner{k:f.k};g.Runner=r
   r.after=func(cmd string,args []string){if cmd=="ip"&&len(args)>2&&args[0]=="-6"&&args[1]=="rule"&&args[2]=="del"{panic("exclusive mark deleted")}}
   func(){defer func(){if recover()!="exclusive mark deleted"{t.Fatal("expected IPv6 deletion interruption")}}();_,_=g.ExecutePartialRemovalObserved(ctx,f.ctl,p,*a.Record)}()
   r.after=nil
   origin,x:=expandedPending(t,f,"partial_rules")
   if len(origin.PartialRemoval.Rules)!=2||origin.PartialRemoval.Rules[0].Status!="deleted"||origin.PartialRemoval.Rules[1].Status!="started"{t.Fatal(origin)}
   advisory,e:=g.InspectPartialReverse(ctx,f.ctl,p,x)
   if e!=nil||advisory.Plan==nil||!reflect.DeepEqual(advisory.Stage.Plan.Ledger,origin.After){t.Fatal(advisory,e)}
   var adds []string
   r.after=func(cmd string,args []string){
    if cmd!="ip"||len(args)<3||args[1]!="rule"||args[2]=="show"{return}
    if args[2]!="add"||len(adds)>=2{t.Fatal("unexpected reverse rule mutation",args)}
    adds=append(adds,args[0])
    if !f.k.guarded(){t.Fatal("guards released before restoration")}
    got,e:=kernelrules.ParseReserved(kernelrules.V6,mustRuleRead(t,f,"-6"));if e!=nil{t.Fatal(e)}
    want:=origin.After.IPv6
    if args[0]=="-6"{want=origin.Before.IPv6}
    if !reflect.DeepEqual(got,want){t.Fatal("retained or restored mark changed",got,want)}
    if args[0]=="-6"&&interrupt{panic("exclusive mark restored")}
   }
   if interrupt{
    func(){defer func(){if recover()!="exclusive mark restored"{t.Fatal("expected IPv6 restoration interruption")}}();_,_=g.ExecutePartialReverseObserved(ctx,f.ctl,p,advisory)}()
    j,x:=expandedPending(t,f,"partial_reverse_rules")
    rows:=j.PartialRemoval.Reverse.Receipts
    if len(rows)!=2||rows[0].Status!="complete"||rows[1].Status!="started"{t.Fatal(rows)}
    n:=f.k.writes
    if out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,"stale");!errors.Is(e,control.ErrRecoveryRequired)||out.Complete||f.k.writes!=n{t.Fatal(out,e)}
    out,e:=g.ResumePartialReverseObserved(ctx,f.ctl,p,x);if e!=nil||!out.Complete||!out.Restored{t.Fatal(out,e)}
   }else{
    out,e:=g.ExecutePartialReverseObserved(ctx,f.ctl,p,advisory);if e!=nil||!out.Complete||!out.Restored{t.Fatal(out,e)}
   }
   if !reflect.DeepEqual(adds,[]string{"-4","-6"})||files.raw!=raw{t.Fatal(adds,files.raw)}
   assertPartialReverseDone(t,f,*prior,*a.Plan)
  })
 }
}
