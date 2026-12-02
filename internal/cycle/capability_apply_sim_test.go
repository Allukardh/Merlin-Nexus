package cycle

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Test-only switch model. It exercises the existing exact ledger reconciler
// and driver Detach against fake tables. Insertion behind a guard is modeled
// here, not implemented as an operational driver or native apply.
type capabilityApplySim struct{
	*capabilityKernelFake
	journal control.Store
	mutations,failAt int
	failAfter bool
	afterMutation func()error
}
func capabilitySimRuleArgs(r kernelrules.Rule,op string)[]string{
	v:=[]string{string(r.Family),"rule",op,"pref",fmt.Sprint(r.Priority),"from",r.Source}
	if r.Family==kernelrules.V6{v=append(v,"fwmark",fmt.Sprintf("0x%x/0xf0000",r.Mark))}
	return append(v,"lookup",r.Table)
}
func capabilitySimRuleRow(r kernelrules.Rule)string{
	if r.Family==kernelrules.V4{return fmt.Sprintf("%d: from %s lookup %s\n",r.Priority,r.Source,r.Table)}
	return fmt.Sprintf("%d: from all fwmark 0x%x/0xf0000 lookup %s\n",r.Priority,r.Mark,r.Table)
}
func(f *capabilityApplySim)Run(ctx context.Context,n string,args ...string)(string,error){
	if err:=ctx.Err();err!=nil{return "",err}
	rule:=n=="ip"&&len(args)>3&&args[1]=="rule"&&(args[2]=="add"||args[2]=="del")
	chain:=len(args)>3&&args[0]=="-t"&&(args[2]=="-I"||args[2]=="-D")
	if !rule&&!chain{return f.capabilityKernelFake.Run(ctx,n,args...)}
	j,err:=f.journal.LoadCapability()
	if err!=nil||j==nil{return "",fmt.Errorf("missing apply journal")}
 if j.Identity.BeforeAbsent{
  if validateInitialCapabilityStages(*j)!=nil{return "",fmt.Errorf("invalid initial apply journal")}
  if j.Phase=="capability_initial_rollback"{
   plan,e:=initialRollbackPlanFromJournal(*j);if e!=nil{return "",e}
   rows:=j.InitialRollback.Removals
   if len(rows)==0||rows[len(rows)-1].Status!="started"{return "",fmt.Errorf("missing reverse receipt")}
   step:=plan.Steps[len(rows)-1]
   match:=false
   if step.Kind=="rule"&&rule{for _,v:=range j.AfterLedger.IPv6{if fmt.Sprint(v.Priority)==step.Name&&reflect.DeepEqual(args,capabilitySimRuleArgs(v,"del")){match=true}}}
   if step.Kind=="attach"&&chain{for _,c:=range j.Firewall.After.Final{if c.Name==step.Name&&n==c.Binary&&reflect.DeepEqual(args,[]string{"-t",c.Table,"-D",c.Parent,"-j",c.Name}){match=true}}}
   if !match{return "",fmt.Errorf("reverse mutation outside receipt")}
  }else if rule{
   if args[2]!="add"||j.Phase!="capability_initial_rules"||len(j.InitialRules)==0{return "",fmt.Errorf("invalid initial rule effect")}
   i:=len(j.InitialRules)-1
   if j.InitialRules[i].Status!="started"||!reflect.DeepEqual(args,capabilitySimRuleArgs(j.AfterLedger.IPv6[i],"add")){return "",fmt.Errorf("initial rule outside receipt")}
  }else{
   if j.Phase!="capability_initial_attach"||len(j.InitialAttachments)==0{return "",fmt.Errorf("invalid initial attachment effect")}
   i:=len(j.InitialAttachments)-1
   c:=j.Firewall.After.Final[i]
   pos:="2";if i==2{pos="1"}
   if j.InitialAttachments[i].Status!="started"||n!=c.Binary||!reflect.DeepEqual(args,[]string{"-t",c.Table,"-I",c.Parent,pos,"-j",c.Name}){return "",fmt.Errorf("initial attachment outside receipt")}
  }
 }else if ValidateCapabilityJournal(*j)!=nil{return "",fmt.Errorf("invalid ordinary apply journal")}
	rollback:=j.Phase=="capability_rollback"||j.Phase=="capability_initial_rollback"
	if !rollback&&j.Phase!="capability_apply"&&j.Phase!="capability_initial_rules"&&j.Phase!="capability_initial_attach"{return "",fmt.Errorf("mutation outside switch phase")}
	from,to:=j.Firewall.Before,j.Firewall.After.Final
	prior,next:=j.BeforeLedger,j.AfterLedger
	if rollback{from,to=to,from;prior,next=next,prior}
	for i,c:=range j.Firewall.After.Temporary{
		o,err:=firewall.InspectTable(c,f.raw[i+2])
		if err!=nil||!o.Complete||!o.Attached||!o.First{return "",fmt.Errorf("both first guards required")}
	}
	var effect func()
	if rule{
		for _,rows:=range [][]kernelrules.Rule{prior.IPv4,prior.IPv6,next.IPv4,next.IPv6}{
			for _,r:=range rows{
				if !reflect.DeepEqual(args,capabilitySimRuleArgs(r,args[2])){continue}
				k:=0;if r.Family==kernelrules.V6{k=1}
				row:=capabilitySimRuleRow(r)
				exists:=strings.Contains(f.raw[k],row)
				if args[2]=="del"&&!exists||args[2]=="add"&&exists{return "",fmt.Errorf("unexpected exact rule state")}
				effect=func(){if args[2]=="del"{f.raw[k]=strings.Replace(f.raw[k],row,"",1)}else{f.raw[k]+=row}}
			}
		}
	}else if j.Phase=="capability_initial_rollback"{
  for i,c:=range from{
   k:=i+2
   if n==c.Binary&&reflect.DeepEqual(args,[]string{"-t",c.Table,"-D",c.Parent,"-j",c.Name}){
    o,e:=firewall.InspectTable(c,f.raw[k]);if e!=nil||!o.Complete||!o.Attached{return "",fmt.Errorf("invalid reverse detachment")}
    effect=func(){f.raw[k]=strings.Replace(f.raw[k],"-A "+c.Parent+" -j "+c.Name+"\n","",1)}
   }
  }
 }else{
		for i,c:=range to{
			k:=i+2
			pos:="2";if i==2{pos="1"}
			if n==c.Binary&&reflect.DeepEqual(args,[]string{"-t",c.Table,"-I",c.Parent,pos,"-j",c.Name}){
				o,e:=firewall.InspectTable(c,f.raw[k])
				if e!=nil||!o.Complete||o.Attached{return "",fmt.Errorf("invalid switch insertion")}
				needle:="-A "+c.Parent+" "
				idx:=strings.Index(f.raw[k],needle)
				if idx<0{return "",fmt.Errorf("missing native parent row")}
				if i<2{
					eol:=strings.Index(f.raw[k][idx:],"\n")
					if eol<0{return "",fmt.Errorf("missing guard line end")}
					idx+=eol+1
				}
				effect=func(){f.raw[k]=f.raw[k][:idx]+needle+"-j "+c.Name+"\n"+f.raw[k][idx:]}
			}
			if i>=len(from){continue}
			old:=from[i]
			if n==old.Binary&&reflect.DeepEqual(args,[]string{"-t",old.Table,"-D",old.Parent,"-j",old.Name}){
				o,e:=firewall.InspectTable(old,f.raw[k])
				if e!=nil||!o.Complete||!o.Attached{return "",fmt.Errorf("invalid switch detachment")}
				effect=func(){f.raw[k]=strings.Replace(f.raw[k],"-A "+old.Parent+" -j "+old.Name+"\n","",1)}
			}
		}
	}
	if effect==nil{return "",fmt.Errorf("unexpected switch mutation")}
	f.mutations++
	if f.mutations==f.failAt&&!f.failAfter{return "",fmt.Errorf("injected before switch effect")}
	effect()
	if f.afterMutation!=nil{if err=f.afterMutation();err!=nil{return "",err}}
	if f.mutations==f.failAt&&f.failAfter{return "",fmt.Errorf("injected after switch effect")}
	return "",nil
}

// A bounded switch from a recognized complete side only. No automated repair
// of mixed intermediate policies; the test-only fault path leaves both guards.
func capabilitySimSwitch(ctx context.Context,r CapabilityRecoveryReader,f *capabilityApplySim,expected string,admitted bool)error{
	lock,err:=runlock.Acquire(r.Controller.LockPath)
	if err!=nil{return err}
	defer lock.Release()
	if !admitted{return fmt.Errorf("independent simulated admission unavailable")}
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return fmt.Errorf("missing simulated journal")}
	if err=ValidateCapabilityJournal(*j);err!=nil{return err}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||d!=expected{return fmt.Errorf("stale simulated journal")}
	rollback:=j.Phase=="capability_rollback"
	if !rollback&&j.Phase!="capability_apply"{return fmt.Errorf("wrong switch phase")}
	side,_,err:=r.readSide(*j)
	if err!=nil||side!=j.Identity.BeforeDigest{return fmt.Errorf("prior committed side required")}
	k,err:=InspectCapabilityKernel(ctx,f,*j)
	if err!=nil{return err}
	if k.Guard4!=runtime.CapabilityGuardAttached||k.Guard6!=runtime.CapabilityGuardAttached{return fmt.Errorf("both guards required")}
	from,to:=j.Firewall.Before,j.Firewall.After.Final
	prior,next:=j.BeforeLedger,j.AfterLedger
	start,end:="before","after"
	if rollback{from,to=to,from;prior,next=next,prior;start,end=end,start}
	if k.ActiveSide==start{
		if err=kernelrules.Reconcile(ctx,f,kernelrules.V4,prior.IPv4,next.IPv4);err!=nil{return err}
		if err=kernelrules.Reconcile(ctx,f,kernelrules.V6,prior.IPv6,next.IPv6);err!=nil{return err}
		for i,c:=range to{
			pos:="2";if i==2{pos="1"}
			// Both filter guards remain first. The intermediate overlap
			// is modeled only; no physical packet or flow-cache claim.
			if _,err=f.Run(ctx,c.Binary,"-t",c.Table,"-I",c.Parent,pos,"-j",c.Name);err!=nil{return err}
			if err=(firewall.Driver{Runner:f}).Detach(ctx,from[i]);err!=nil{return err}
		}
	}else if k.ActiveSide!=end{return fmt.Errorf("unknown switch side")}
	k,err=InspectCapabilityKernel(ctx,f,*j)
	if err!=nil||k.ActiveSide!=end||k.Guard4!=runtime.CapabilityGuardAttached||k.Guard6!=runtime.CapabilityGuardAttached{return fmt.Errorf("switch not verified: %v",err)}
	// In the real controller safety must be independently re-established.
	// This model never writes committed state or releases either guard.
	if rollback{return nil}
	_,err=advanceCapabilityJournalFileLocked(ctx,r.Controller.Journal,d,CapabilityJournalStep{Kind:"phase",Phase:"capability_verify"},j.UpdatedUnix+1)
	return err
}

func TestCapabilitySimSwitchThroughWholeTransaction(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		for _,rollback:=range []bool{false,true}{
			t.Run(fmt.Sprintf("recovery_%t_rollback_%t",recovery,rollback),func(t *testing.T){
				j:=capabilityJournalFixture(t)
				if recovery{j=capabilityRecoveryJournalFixture(t)}
				r,_,_:=capabilityReaderFixture(t,j,false)
				stage:=&capabilityStageGuardSim{capabilityKernelFake:capabilityKernelFixture(j,false,false,false),journal:r.Controller.Journal}
				for i:=0;i<9;i++{
					done,err:=capabilitySimStageGuardOne(context.Background(),r,stage,capabilitySimFingerprint(t,r),true)
					if err!=nil||done!=(i==8){t.Fatalf("stage %d: %t / %v",i,done,err)}
				}
				f:=&capabilityApplySim{capabilityKernelFake:stage.capabilityKernelFake,journal:r.Controller.Journal}
				if err:=capabilitySimSwitch(context.Background(),r,f,capabilitySimFingerprint(t,r),true);err!=nil{t.Fatal(err)}
				cur,err:=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				phase:="capability_persist";if rollback{phase="capability_rollback"}
				d:=capabilitySimFingerprint(t,r)
				if _,err=advanceCapabilityJournalFile(context.Background(),r.Controller,d,CapabilityJournalStep{Kind:"phase",Phase:phase},cur.UpdatedUnix+1);err!=nil{t.Fatal(err)}
				if rollback{if err=capabilitySimSwitch(context.Background(),r,f,capabilitySimFingerprint(t,r),true);err!=nil{t.Fatal(err)}}
				release:=&capabilityReleaseSim{capabilityKernelFake:f.capabilityKernelFake,journal:r.Controller.Journal}
				for i:=0;i<4;i++{
					done,err:=capabilitySimPersistReleaseOne(context.Background(),r,release,capabilitySimFingerprint(t,r),true)
					if err!=nil||done!=(i==3){t.Fatalf("release %d: %t / %v",i,done,err)}
				}
				cur,err=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				clean:=&capabilityCleanupSim{capabilityKernelFake:f.capabilityKernelFake,journal:r.Controller.Journal,chains:capabilityRetiredChains(*cur)}
				for i:=0;i<5;i++{
					done,err:=capabilitySimCleanupOne(context.Background(),r,clean,capabilitySimFingerprint(t,r),true)
					if err!=nil||done!=(i==4){t.Fatalf("cleanup %d: %t / %v",i,done,err)}
				}
				cur,err=r.Controller.Journal.LoadCapability();if err!=nil||cur==nil{t.Fatal(err)}
				k,err:=InspectCapabilityKernel(context.Background(),clean,*cur)
				if err!=nil||len(k.Cleanup)!=5{t.Fatal("final kernel not verified",err)}
				wantSide,wantDigest:="after",j.Identity.AfterDigest
				if rollback{wantSide,wantDigest="before",j.Identity.BeforeDigest}
				side,_,err:=r.readSide(*cur)
				if err!=nil||side!=wantDigest||k.ActiveSide!=wantSide{t.Fatal("wrong final side",err)}
				for _,v:=range k.Cleanup{if v.Exists{t.Fatal("retired chain remains")}}
			})
		}
	}
}
func TestCapabilitySimSwitchInterruptedEveryMutation(t *testing.T){
	for _,recovery:=range []bool{false,true}{
		j:=capabilityJournalFixture(t)
		if recovery{j=capabilityRecoveryJournalFixture(t)}
		j=capabilityAdvancePhase(t,capabilityAdvanceGuarded(t,j),"capability_apply")
		for at:=1;at<=7;at++{
			for _,after:=range []bool{false,true}{
				t.Run(fmt.Sprintf("recovery_%t_at_%d_after_%t",recovery,at,after),func(t *testing.T){
					r,d,_:=capabilityReaderFixture(t,j,false)
					f:=&capabilityApplySim{capabilityKernelFake:capabilityKernelFixture(j,false,true,true),journal:r.Controller.Journal,failAt:at,failAfter:after}
					if err:=capabilitySimSwitch(context.Background(),r,f,d,true);err==nil||f.mutations!=at{t.Fatal("fault not reached",err,f.mutations)}
					for i,c:=range j.Firewall.After.Temporary{
						o,err:=firewall.InspectTable(c,f.raw[i+2])
						if err!=nil||!o.Complete||!o.Attached||!o.First{t.Fatal("guard lost",err)}
					}
					if capabilitySimFingerprint(t,r)!=d{t.Fatal("journal advanced on ambiguous effect")}
					side,_,err:=r.readSide(j);if err!=nil||side!=j.Identity.BeforeDigest{t.Fatal("committed state changed",err)}
					// Re-enter only if exact known complete side is observed.
					_,obsErr:=InspectCapabilityKernel(context.Background(),f,j)
					f.failAt=0
					before:=f.mutations
					if err=capabilitySimSwitch(context.Background(),r,f,d,true);obsErr!=nil&&(err==nil||f.mutations!=before){t.Fatal("mixed state guessed")}
				})
			}
		}
	}
}
