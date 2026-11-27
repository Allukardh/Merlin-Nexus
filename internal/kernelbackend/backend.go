// Package kernelbackend binds exact policy rules and staged firewall chains
// to the guarded transaction. It is intentionally not exposed by the CLI.
// Physical discovery, postconditions and state persistence remain injected.
package kernelbackend

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

type State struct {
	Slot string
	Ledger kernelrules.Ledger
	Assignments []routing.Assignment
	Chains []firewall.Chain
}

// Observer must independently re-read intent, exact actual current route,
// probe freshness, legacy absence, native rules and local-prefix evidence.
// Verify must use bounded read-only kernel checks (no network waits).
type Observer interface {
	Preflight(context.Context,routing.Transition)error
	Verify(context.Context,State)error
	Persist(context.Context,State)error
}

type ChainDriver interface {
	Inspect(context.Context,firewall.Chain)(firewall.Observation,error)
	StageTracked(context.Context,firewall.Chain)(bool,error)
	AttachFirst(context.Context,firewall.Chain)error
	Detach(context.Context,firewall.Chain)error
	RemoveDetached(context.Context,firewall.Chain)error
}

type Request struct {
	Transition routing.Transition
	Prior State
	OldProjection routing.KernelProjection
	NewProjection routing.KernelProjection
	LAN firewall.LAN
}

type Backend struct{
	runner systemio.Runner
	driver ChainDriver
	observer Observer
	before,after State
	plan firewall.Plan
	created []firewall.Chain
	uncertainStage bool
	mutated bool
	restored bool
	persisted bool
	released bool
	stageRecorder func(firewall.Chain,string)error
}

func assignmentMap(a []routing.Assignment)map[string]routing.Assignment{
	m:=map[string]routing.Assignment{};for _,v:=range a{m[v.IP]=v};return m
}
func sameAssignments(a,b []routing.Assignment)bool{
	return len(a)==len(b)&&len(assignmentMap(a))==len(a)&&len(assignmentMap(b))==len(b)&&reflect.DeepEqual(assignmentMap(a),assignmentMap(b))
}
func projectedAssignments(p routing.KernelProjection)[]routing.Assignment{
	var out []routing.Assignment
	for _,t:=range p.IPv6Targets{out=append(out,routing.Assignment{IP:t.IPv4,MAC:t.MAC,Destination:t.Destination})}
	return out
}
func sameLedger(a,b kernelrules.Ledger)bool{
	canon:=func(in []kernelrules.Rule)[]kernelrules.Rule{
		out:=append([]kernelrules.Rule{},in...)
		sort.Slice(out,func(i,j int)bool{return out[i].Priority<out[j].Priority})
		return out
	}
	return reflect.DeepEqual(canon(a.IPv4),canon(b.IPv4))&&reflect.DeepEqual(canon(a.IPv6),canon(b.IPv6))
}

// Run builds both family policies and exact chain specifications from the
// same decision, then executes under the shared journal and lock.
func Run(ctx context.Context,c control.Controller,runner systemio.Runner,driver ChainDriver,observer Observer,req Request)(routing.TransactionResult,error){
	if runner==nil||driver==nil||observer==nil{return routing.TransactionResult{},fmt.Errorf("complete kernel adapters required")}
	if !sameAssignments(req.Prior.Assignments,req.Transition.Previous)||
		!sameAssignments(projectedAssignments(req.OldProjection),req.Transition.Previous)||
		!sameAssignments(projectedAssignments(req.NewProjection),req.Transition.Desired){
		return routing.TransactionResult{},fmt.Errorf("projection and transition disagree")
	}
	old,err:=kernelrules.Build(req.OldProjection,req.Prior.Ledger)
	if err!=nil||!sameLedger(old,req.Prior.Ledger){return routing.TransactionResult{},fmt.Errorf("prior projection/ledger mismatch: %v",err)}
	slot:="A"
	switch req.Prior.Slot{
	case "":
		if len(req.Prior.Chains)!=0||len(req.Prior.Assignments)!=0||len(old.IPv4)+len(old.IPv6)!=0{return routing.TransactionResult{},fmt.Errorf("missing prior slot")}
	case "A","B":
		if req.Prior.Slot=="A"{slot="B"}
		priorPlan,e:=firewall.Build(req.OldProjection,req.OldProjection,req.LAN,req.Prior.Slot)
		if e!=nil||!reflect.DeepEqual(priorPlan.Final,req.Prior.Chains){return routing.TransactionResult{},fmt.Errorf("prior chain scope differs; explicit repair required")}
	default:return routing.TransactionResult{},fmt.Errorf("invalid prior slot")
	}
	p,err:=firewall.Build(req.OldProjection,req.NewProjection,req.LAN,slot)
	if err!=nil{return routing.TransactionResult{},err}
	ledger,err:=kernelrules.Build(req.NewProjection,old)
	if err!=nil{return routing.TransactionResult{},err}
	if req.Transition.PreviousIntentFingerprint!=""{
  gate,ok:=observer.(interface{ValidateIntentTransition(routing.Transition)error})
  if !ok{return routing.TransactionResult{},fmt.Errorf("dedicated intent observer required")}
  if e:=gate.ValidateIntentTransition(req.Transition);e!=nil{return routing.TransactionResult{},e}
  if len(p.AffectedMACs)==0{return routing.TransactionResult{},fmt.Errorf("intent transaction has no affected policy")}
  if sameAssignments(req.Transition.Previous,req.Transition.Desired)&&sameLedger(old,ledger){return routing.TransactionResult{},fmt.Errorf("equal-assignment transaction must change rule ledger")}
 }else if sameAssignments(req.Transition.Previous,req.Transition.Desired){
		if !sameLedger(old,ledger)||len(p.AffectedMACs)!=0{return routing.TransactionResult{},fmt.Errorf("policy drift requires explicit repair")}
	}else if len(p.AffectedMACs)==0{return routing.TransactionResult{},fmt.Errorf("changed transition without affected guard")}
	b:=&Backend{runner:runner,driver:driver,observer:observer,before:req.Prior,
		after:State{Slot:slot,Ledger:ledger,Assignments:req.Transition.Desired,Chains:p.Final},plan:p}
	return c.ExecuteDetailed(ctx,b,req.Transition,old,ledger,&control.FirewallRecord{Before:req.Prior.Chains,After:p})
}

func(b *Backend) verifyRules(ctx context.Context,l kernelrules.Ledger)error{
	a,err:=b.runner.Run(ctx,"ip","-4","rule","show");if err!=nil{return err}
	z,err:=b.runner.Run(ctx,"ip","-6","rule","show");if err!=nil{return err}
	return l.Verify(a,z)
}
func(b *Backend) check(ctx context.Context,c firewall.Chain,attached bool,position int)error{
	o,err:=b.driver.Inspect(ctx,c);if err!=nil{return err}
	if !o.Complete||o.Attached!=attached||(position>0&&o.Position!=position){return fmt.Errorf("unexpected chain state %s: %+v",c.Name,o)}
	return nil
}
func(b *Backend) checkBefore(ctx context.Context)error{
	if err:=b.verifyRules(ctx,b.before.Ledger);err!=nil{return err}
	for _,c:=range b.before.Chains{if err:=b.check(ctx,c,true,1);err!=nil{return err}}
	return nil
}
func(b *Backend) allNew()[]firewall.Chain{
	return append(append([]firewall.Chain{},b.plan.Final...),b.plan.Temporary...)
}
func(b *Backend) Prepare(ctx context.Context,t routing.Transition)error{
	if err:=b.observer.Preflight(ctx,t);err!=nil{return err}
	if err:=b.checkBefore(ctx);err!=nil{return err}
	// Preflight every new name before staging any of them.
	for _,c:=range b.allNew(){
		o,err:=b.driver.Inspect(ctx,c);if err!=nil{return err}
		if o.Exists||o.Attached{return fmt.Errorf("unowned chain already exists: %s",c.Name)}
	}
	for _,c:=range b.allNew(){
		if b.stageRecorder==nil{return fmt.Errorf("stage recorder unavailable")}
		if err:=b.stageRecorder(c,"started");err!=nil{return err}
		created,err:=b.driver.StageTracked(ctx,c)
		status:="uncertain"
		if created{
			b.created=append(b.created,c)
			status="created_partial";if err==nil{status="created_complete"}
		}else{b.uncertainStage=true}
		if writeErr:=b.stageRecorder(c,status);writeErr!=nil{return errors.Join(err,writeErr)}
		if err!=nil{return err}
		if !created{return fmt.Errorf("stage returned without creation evidence")}
	}
	return nil
}
func(b *Backend) Recheck(ctx context.Context,t routing.Transition)error{
	if err:=b.observer.Preflight(ctx,t);err!=nil{return err}
	if err:=b.checkBefore(ctx);err!=nil{return err}
	for _,c:=range b.allNew(){if err:=b.check(ctx,c,false,0);err!=nil{return err}}
	return nil
}
func(b *Backend) Guard(ctx context.Context,_ routing.Transition)error{
	for _,c:=range b.plan.Temporary{if err:=b.driver.AttachFirst(ctx,c);err!=nil{return err}}
	return b.guards(ctx,1,1)
}
func(b *Backend) guards(ctx context.Context,p4,p6 int)error{
	for i,c:=range b.plan.Temporary{
		pos:=p4;if i==1{pos=p6}
		if err:=b.check(ctx,c,true,pos);err!=nil{return err}
	}
	return nil
}
// Recovery can encounter the temporary guard first, or second behind one
// of our exact final guards. Unknown preceding native rules are unsafe.
func(b *Backend) recoveryGuards(ctx context.Context)error{
	for i,c:=range b.plan.Temporary{
		o,err:=b.driver.Inspect(ctx,c);if err!=nil{return err}
		if !o.Complete||!o.Attached{return fmt.Errorf("temporary guard missing")}
		if o.Position==1{continue}
		if o.Position!=2{return fmt.Errorf("temporary guard not safely ordered")}
		known:=b.check(ctx,b.after.Chains[i],true,1)==nil
		if !known&&len(b.before.Chains)>0{known=b.check(ctx,b.before.Chains[i],true,1)==nil}
		if !known{return fmt.Errorf("unknown rule precedes temporary guard")}
	}
	return nil
}
func(b *Backend) activate(ctx context.Context,i int)error{
	if err:=b.driver.AttachFirst(ctx,b.after.Chains[i]);err!=nil{return err}
	if len(b.before.Chains)>0{if err:=b.driver.Detach(ctx,b.before.Chains[i]);err!=nil{return err}}
	return b.check(ctx,b.after.Chains[i],true,1)
}
func(b *Backend) ApplyIPv4(ctx context.Context,_ routing.Transition)error{
	if err:=b.guards(ctx,1,1);err!=nil{return err}
	b.mutated=true
	if err:=kernelrules.Reconcile(ctx,b.runner,kernelrules.V4,b.before.Ledger.IPv4,b.after.Ledger.IPv4);err!=nil{return err}
	if err:=b.activate(ctx,0);err!=nil{return err}
	return b.guards(ctx,2,1)
}
func(b *Backend) ApplyIPv6(ctx context.Context,_ routing.Transition)error{
	if err:=b.guards(ctx,2,1);err!=nil{return err}
	b.mutated=true
	if err:=kernelrules.Reconcile(ctx,b.runner,kernelrules.V6,b.before.Ledger.IPv6,b.after.Ledger.IPv6);err!=nil{return err}
	if err:=b.activate(ctx,1);err!=nil{return err}
	if err:=b.activate(ctx,2);err!=nil{return err}
	return b.guards(ctx,2,2)
}
func(b *Backend) Verify(ctx context.Context,_ routing.Transition)error{
	if err:=b.guards(ctx,2,2);err!=nil{return err}
	if err:=b.verifyRules(ctx,b.after.Ledger);err!=nil{return err}
	for _,c:=range b.after.Chains{if err:=b.check(ctx,c,true,1);err!=nil{return err}}
	for _,c:=range b.before.Chains{if err:=b.check(ctx,c,false,0);err!=nil{return err}}
	return b.observer.Verify(ctx,b.after)
}
func(b *Backend) Persist(ctx context.Context,_ routing.Transition)error{
	if err:=b.observer.Persist(ctx,b.after);err!=nil{return err}
	b.persisted=true
	return nil
}
func(b *Backend) Restore(ctx context.Context,_ routing.Transition)error{
	if b.mutated{
		// Refuse speculative changes if a native rebuild destroyed guards.
		if err:=b.recoveryGuards(ctx);err!=nil{return err}
		if err:=kernelrules.Recover(ctx,b.runner,kernelrules.V4,b.after.Ledger.IPv4,b.before.Ledger.IPv4);err!=nil{return err}
		if err:=kernelrules.Recover(ctx,b.runner,kernelrules.V6,b.after.Ledger.IPv6,b.before.Ledger.IPv6);err!=nil{return err}
		for i,c:=range b.after.Chains{
			if err:=b.driver.Detach(ctx,c);err!=nil{return err}
			if len(b.before.Chains)>0{
				old:=b.before.Chains[i]
				// Existing old filter may sit under the temporary guard.
				if err:=b.driver.Detach(ctx,old);err!=nil{return err}
				if err:=b.driver.AttachFirst(ctx,old);err!=nil{return err}
			}
		}
	}
	if err:=b.verifyRules(ctx,b.before.Ledger);err!=nil{return err}
	for _,c:=range b.before.Chains{
		o,err:=b.driver.Inspect(ctx,c);if err!=nil{return err}
		if !o.Complete||!o.Attached{return fmt.Errorf("prior chain not restored")}
	}
	if err:=b.observer.Verify(ctx,b.before);err!=nil{return err}
	if b.mutated {if err:=b.observer.Persist(ctx,b.before);err!=nil{return err}}
	b.restored=true
	return nil
}
func(b *Backend) Unguard(ctx context.Context,_ routing.Transition)error{
	if !b.restored&&!b.persisted{return fmt.Errorf("no verified persisted state")}
	state:=b.after
	if b.restored{state=b.before}
	if err:=b.verifyRules(ctx,state.Ledger);err!=nil{return err}
	if b.mutated{if err:=b.recoveryGuards(ctx);err!=nil{return err}}
	for _,c:=range b.plan.Temporary{if err:=b.driver.Detach(ctx,c);err!=nil{return err}}
	for _,c:=range state.Chains{if err:=b.check(ctx,c,true,1);err!=nil{return err}}
	b.released=true
	return nil
}
func(b *Backend) Cleanup(ctx context.Context,_ routing.Transition)error{
	if b.uncertainStage{return fmt.Errorf("unconfirmed stage creation; manual inspection required")}
	var errs []error
	committed:=b.persisted&&!b.restored&&b.released
	if committed{
		for _,c:=range b.before.Chains{errs=append(errs,b.driver.RemoveDetached(ctx,c))}
		for _,c:=range b.plan.Temporary{errs=append(errs,b.driver.RemoveDetached(ctx,c))}
	}else{
		for i:=len(b.created)-1;i>=0;i--{errs=append(errs,b.driver.RemoveDetached(ctx,b.created[i]))}
	}
	return errors.Join(errs...)
}

func(b *Backend)SetStageRecorder(fn func(firewall.Chain,string)error){b.stageRecorder=fn}

func(b *Backend) RecoveryIdentity(ctx context.Context)(*control.RecoveryIdentity,error){
 if o,ok:=b.observer.(interface{RecoveryIdentity(context.Context)(*control.RecoveryIdentity,error)});ok{return o.RecoveryIdentity(ctx)}
 return nil,nil
}
