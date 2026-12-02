package cycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/kernelrules"
	"github.com/Allukardh/Merlin-Nexus/internal/preflight"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// CapabilityKernelObservation is limited to exact reserved rules and
// expected chain bodies, references, order and historical receipt scope.
// It deliberately cannot set AuditComplete or either side's safety.
type CapabilityKernelObservation struct {
	ActiveSide string
	Ledger kernelrules.Ledger
	Active runtime.CapabilityActivePolicy
	Guard4,Guard6 runtime.CapabilityGuardState
	// Fingerprint of full table/rule captures, including native rows and
	// inactive prefix lengths. Detect visible changes across integrated reads
	// without exposing raw kernel listings.
	captureDigest [32]byte
	Cleanup []CapabilityCleanupObservation
	// Advisory only: an interrupted initial application is not confirmed.
	InitialEffect initialInterruptedEffect
}

type CapabilityCleanupObservation struct {
	Name string
	Exists bool
	PrefixLength int
}

type capabilityKernelCapture [5]string

func readCapabilityKernel(ctx context.Context,r systemio.Runner)(capabilityKernelCapture,error){
	var out capabilityKernelCapture
	for i,cmd:=range [][]string{
		{"ip","-4","rule","show"},{"ip","-6","rule","show"},
		{"iptables","-t","filter","-S"},{"ip6tables","-t","filter","-S"},{"ip6tables","-t","mangle","-S"},
	}{
		if err:=ctx.Err();err!=nil{return out,err}
		raw,err:=r.Run(ctx,cmd[0],cmd[1:]...)
		if err!=nil{return out,err}
		if strings.TrimSpace(raw)==""{return out,fmt.Errorf("empty kernel capture")}
		out[i]=raw
	}
	return out,ctx.Err()
}

// InspectCapabilityKernel performs read-only observations, intended under
// the shared control lock. Exact double captures reject visible drift,
// not transient or external noncooperating mutations. Unknown or partial
// objects are never adopted. Only the ordered, retired cleanup scope may
// have a shrinking exact prefix or be absent after a started receipt.
func InspectCapabilityKernel(ctx context.Context,r systemio.Runner,j control.CapabilityJournal)(CapabilityKernelObservation,error){
	var zero CapabilityKernelObservation
	if r==nil{return zero,fmt.Errorf("missing kernel reader")}
	if err:=ValidateCapabilityJournal(j);err!=nil{return zero,err}
	first,err:=captureStableCapabilityKernel(ctx,r)
	if err!=nil{return zero,err}
	f:=j.Firewall
	all:=append(append(append([]firewall.Chain(nil),f.Before...),f.After.Final...),f.After.Temporary...)
	known,err:=capabilityKernelKnownChains(first,all)
	if err!=nil{return zero,err}
	observed:=map[string]firewall.Observation{}
	markOwned:=map[string]bool{}
	cleanup:=map[string]string{}
	for _,v:=range j.Cleanup{cleanup[v.Name]=v.Status}
	for i,c:=range all{
		o,err:=firewall.InspectTable(c,first[known[c.Name]])
		if err!=nil{return zero,err}
		if status,ok:=cleanup[c.Name];ok{
			// InspectTable already proves exact prefix and all references.
			// A deletion receipt cannot coexist with a recreated chain.
			if o.Attached||status=="deleted"&&o.Exists{return zero,fmt.Errorf("cleanup receipt contradicts kernel: %s",c.Name)}
		}else if i<3{
			if !o.Complete{return zero,fmt.Errorf("prior chain incomplete: %s",c.Name)}
		}else{
			n:=i-3
			if n<len(j.Stages)&&j.Stages[n].Status=="created_complete"{
				if !o.Complete{return zero,fmt.Errorf("confirmed chain incomplete: %s",c.Name)}
			}else if o.Exists||n<len(j.Stages){
				return zero,fmt.Errorf("unconfirmed stage: %s",c.Name)
			}
		}
		observed[c.Name]=o
		// The only permitted incomplete mangle object is an exact detached
		// shrinking prefix with a historical started cleanup receipt.
		if c.Table=="mangle"&&(o.Complete||o.Exists&&cleanup[c.Name]=="started"){markOwned[c.Name]=true}
	}
	if err=checkCapabilityKernelConflicts(first,markOwned);err!=nil{return zero,err}
	guard:=func(c firewall.Chain)(runtime.CapabilityGuardState,error){
		o:=observed[c.Name]
		if !o.Attached{return runtime.CapabilityGuardDetached,nil}
		if !o.Complete||!o.First{return "",fmt.Errorf("guard not first: %s",c.Name)}
		return runtime.CapabilityGuardAttached,nil
	}
	g4,err:=guard(f.After.Temporary[0]);if err!=nil{return zero,err}
	g6,err:=guard(f.After.Temporary[1]);if err!=nil{return zero,err}
	o:=runtime.CapabilityRecoveryObservation{Guard4:g4,Guard6:g6}
	if _,err=capabilityObservationPhase(j,o);err!=nil{return zero,err}
	matches:=func(active,inactive []firewall.Chain,l kernelrules.Ledger)bool{
		if l.Verify(first[0],first[1])!=nil{return false}
		for i,c:=range active{
			pos:=1
			if i==0&&g4==runtime.CapabilityGuardAttached||i==1&&g6==runtime.CapabilityGuardAttached{pos=2}
			v:=observed[c.Name]
			if !v.Complete||!v.Attached||v.Position!=pos||observed[inactive[i].Name].Attached{return false}
		}
		return true
	}
	old:=matches(f.Before,f.After.Final,j.BeforeLedger)
	next:=matches(f.After.Final,f.Before,j.AfterLedger)
	if old==next{return zero,fmt.Errorf("mixed or unknown active policy")}
	side:="before";chains,l:=f.Before,j.BeforeLedger
	if next{side="after";chains,l=f.After.Final,j.AfterLedger}
	switch j.Phase{
	case "capability_prepare","capability_guard","capability_release_before","capability_cleanup_before":
		if !old{return zero,fmt.Errorf("unexpected desired policy in prior phase")}
	case "capability_persist","capability_release_after","capability_cleanup_after":
		if !next{return zero,fmt.Errorf("unexpected prior policy in desired phase")}
	}
	var retired []CapabilityCleanupObservation
	for _,name:=range j.CleanupNames(){
		v:=observed[name]
		if v.Attached{return zero,fmt.Errorf("cleanup scope still attached: %s",name)}
		retired=append(retired,CapabilityCleanupObservation{Name:name,Exists:v.Exists,PrefixLength:v.PrefixLength})
	}
	raw,err:=json.Marshal(first)
	if err!=nil{return zero,err}
	return CapabilityKernelObservation{ActiveSide:side,Ledger:l,captureDigest:sha256.Sum256(raw),Cleanup:retired,
		Active:runtime.CapabilityActivePolicy{IPv4:chains[0].Rules,IPv6:chains[1].Rules,Mark6:chains[2].Rules},
		Guard4:g4,Guard6:g6},nil
}

func captureStableCapabilityKernel(ctx context.Context,r systemio.Runner)(capabilityKernelCapture,error){
	var zero capabilityKernelCapture
	if ctx==nil||r==nil{return zero,fmt.Errorf("explicit kernel capture adapters required")}
	first,err:=readCapabilityKernel(ctx,r)
	if err!=nil{return zero,err}
	second,err:=readCapabilityKernel(ctx,r)
	if err!=nil{return zero,err}
	if first!=second{return zero,fmt.Errorf("kernel capture changed")}
	return first,nil
}

// Check all owned names and references against the precise allowed set.
// In the unchanged case this set contains only the three committed chains,
// so detached retired chains and temporary guards are not silently adopted.
func capabilityKernelKnownChains(first capabilityKernelCapture,all []firewall.Chain)(map[string]int,error){
	known:=map[string]int{}
	for _,c:=range all{
		k:=2
		if c.Binary=="ip6tables"{k=3;if c.Table=="mangle"{k=4}}
		known[c.Name]=k
	}
	for k:=2;k<=4;k++{
		// Reject Nexus objects or references outside the exact table/name
		// scope, including a dangling reference not declared in the table.
		for _,line:=range strings.Split(first[k],"\n"){
			v:=strings.Fields(line)
			if len(v)<2{continue}
			check:=func(name string)bool{return !strings.HasPrefix(name,"NX")||known[name]==k}
			if !check(v[1]){return nil,fmt.Errorf("unowned Nexus object %s",v[1])}
			for i:=2;i+1<len(v);i++{
				if (v[i]=="-j"||v[i]=="--jump"||v[i]=="-g"||v[i]=="--goto")&&!check(v[i+1]){
					return nil,fmt.Errorf("unowned Nexus reference %s",v[i+1])
				}
			}
		}
	}
	return known,nil
}

func checkCapabilityKernelConflicts(first capabilityKernelCapture,markOwned map[string]bool)error{
	for i:=2;i<=4;i++{if preflight.LegacyLines(first[i]){return fmt.Errorf("legacy firewall reference remains")}}
	if len(preflight.MarkConflicts(first[4],markOwned))!=0{return fmt.Errorf("native mark collision")}
	return nil
}

// inspectCommittedCapabilityKernel is read-only and requires a validated
// committed record. No journal or staged/temporary chain is permitted.
func inspectCommittedCapabilityKernel(ctx context.Context,r systemio.Runner,record runtime.CapabilityRecord)(CapabilityKernelObservation,error){
	var zero CapabilityKernelObservation
	if err:=record.Validate();err!=nil{return zero,err}
	first,err:=captureStableCapabilityKernel(ctx,r);if err!=nil{return zero,err}
	known,err:=capabilityKernelKnownChains(first,record.Chains);if err!=nil{return zero,err}
	owned:=map[string]bool{}
	for _,c:=range record.Chains{
		o,err:=firewall.InspectTable(c,first[known[c.Name]])
		if err!=nil{return zero,err}
		if !o.Complete||!o.Attached||!o.First||o.Position!=1{return zero,fmt.Errorf("committed chain not exact and first: %s",c.Name)}
		if c.Table=="mangle"{owned[c.Name]=true}
	}
	if err=checkCapabilityKernelConflicts(first,owned);err!=nil{return zero,err}
	if err=record.Ledger.Verify(first[0],first[1]);err!=nil{return zero,err}
	raw,err:=json.Marshal(first);if err!=nil{return zero,err}
	if err=ctx.Err();err!=nil{return zero,err}
	return CapabilityKernelObservation{ActiveSide:"committed",Ledger:record.Ledger,captureDigest:sha256.Sum256(raw),
		Active:runtime.CapabilityActivePolicy{IPv4:record.Chains[0].Rules,IPv6:record.Chains[1].Rules,Mark6:record.Chains[2].Rules},
		Guard4:runtime.CapabilityGuardDetached,Guard6:runtime.CapabilityGuardDetached},nil
}

// inspectInitialDetachedCapabilityKernel shares the stable capture and
// conflict checks without fabricating an active prior policy. Only exact
// confirmed stages and first-position confirmed guards may exist. Incomplete or uncertain receipts
// require review even if the observed object appears complete.
func inspectInitialDetachedCapabilityKernel(ctx context.Context,r systemio.Runner,j control.CapabilityJournal)(CapabilityKernelObservation,error){
 return inspectInitialReturnKernel(ctx,r,j,"")
}

// A started release is observable only as still attached in the same
// invocation that wrote it. Never infer completion after interruption.
func inspectInitialReturnKernel(ctx context.Context,r systemio.Runner,j control.CapabilityJournal,inFlight string)(CapabilityKernelObservation,error){
 return inspectInitialKernelMode(ctx,r,j,inFlight,false)
}

// review enables observation of one unresolved application effect only.
// It never changes the journal, grants ownership or relaxes guards.
func inspectInitialKernelMode(ctx context.Context,r systemio.Runner,j control.CapabilityJournal,inFlight string,review bool)(CapabilityKernelObservation,error){
 return inspectInitialKernelWithRollback(ctx,r,j,inFlight,review,false)
}

func inspectInitialKernelWithRollback(ctx context.Context,r systemio.Runner,j control.CapabilityJournal,inFlight string,review,rollback bool)(CapabilityKernelObservation,error){
 var zero CapabilityKernelObservation
 if err:=validateInitialCapabilityStages(j);err!=nil{return zero,err}
 if rollback!=(j.Phase=="capability_initial_rollback")||rollback&&(review||inFlight!=""){return zero,fmt.Errorf("dedicated initial rollback observation required")}
 historicalRollback:=j.InitialRollback!=nil&&(j.Phase=="capability_initial_return"||j.Phase=="capability_initial_return_cleanup")
 var shape initialRollbackShape
 if rollback{var err error;shape,err=initialRollbackExpected(j);if err!=nil{return zero,err}}
 if review&&(inFlight!=""||(j.Phase!="capability_initial_rules"&&j.Phase!="capability_initial_attach")){return zero,fmt.Errorf("invalid initial application review phase")}
 first,err:=captureStableCapabilityKernel(ctx,r);if err!=nil{return zero,err}
 all:=append(append([]firewall.Chain(nil),j.Firewall.After.Final...),j.Firewall.After.Temporary...)
 known,err:=capabilityKernelKnownChains(first,all);if err!=nil{return zero,err}
 markOwned:=map[string]bool{}
 guards:=[2]runtime.CapabilityGuardState{runtime.CapabilityGuardDetached,runtime.CapabilityGuardDetached}
 var retired []CapabilityCleanupObservation
 var active runtime.CapabilityActivePolicy
 var effect initialInterruptedEffect
 for i,c:=range all{
  o,err:=firewall.InspectTable(c,first[known[c.Name]]);if err!=nil{return zero,err}
  attached:=false
  position:=1
  if rollback&&i<3{
   attached=i<shape.attachments
   if shape.pending.Kind=="attach"&&shape.pending.Name==c.Name{
    attached=o.Attached
    effect=initialInterruptedEffect{Kind:"attach",Name:c.Name,Present:attached}
   }
   if attached{if i<2{position=2};switch i{case 0:active.IPv4=c.Rules;case 1:active.IPv6=c.Rules;case 2:active.Mark6=c.Rules}}
  }else if !historicalRollback&&i<3&&i<len(j.InitialAttachments){
   receipt:=j.InitialAttachments[i]
   if receipt.Status=="started"&&inFlight!=c.Name&&!review{return zero,fmt.Errorf("initial attachment requires review: %s",c.Name)}
   attached=receipt.Status=="attached"
   if review&&receipt.Status=="started"{
    if effect.Kind!=""{return zero,fmt.Errorf("multiple interrupted effects")}
    effect=initialInterruptedEffect{Kind:"attach",Name:c.Name,Present:o.Attached}
    attached=o.Attached
   }
   if attached{
    if i<2{position=2}
    switch i{case 0:active.IPv4=c.Rules;case 1:active.IPv6=c.Rules;case 2:active.Mark6=c.Rules}
   }
  }
  if i>=3&&i-3<len(j.Guards){
   if j.Guards[i-3].Status!="attached"{return zero,fmt.Errorf("initial guard requires review: %s",c.Name)}
   attached=true
   if i-3<len(j.Releases){
    receipt:=j.Releases[i-3]
    switch receipt.Status{
    case "detached":attached=false
    case "started":if inFlight!=c.Name{return zero,fmt.Errorf("initial release requires review: %s",c.Name)}
    }
   }
   if attached{guards[i-3]=runtime.CapabilityGuardAttached}
  }
  if o.Attached!=attached||attached&&(!o.Complete||o.Position!=position){return zero,fmt.Errorf("unexpected initial chain attachment: %s",c.Name)}
  if i<len(j.Cleanup){
   // Only a previously confirmed detached stage with a started removal
   // may shrink to an exact prefix or disappear across a crash.
   if j.Cleanup[i].Status=="deleted"&&o.Exists{return zero,fmt.Errorf("deleted initial chain recreated: %s",c.Name)}
   if c.Table=="mangle"&&o.Exists{markOwned[c.Name]=true}
   retired=append(retired,CapabilityCleanupObservation{Name:c.Name,Exists:o.Exists,PrefixLength:o.PrefixLength})
  }else if i<len(j.Stages){
   if j.Stages[i].Status!="created_complete"||!o.Complete{return zero,fmt.Errorf("initial stage requires review: %s",c.Name)}
   if c.Table=="mangle"{markOwned[c.Name]=true}
  }else if o.Exists{return zero,fmt.Errorf("unowned initial chain: %s",c.Name)}
 }
 if err=checkCapabilityKernelConflicts(first,markOwned);err!=nil{return zero,err}
 ledger:=kernelrules.Ledger{}
 if rollback{
  ledger.IPv6=append(ledger.IPv6,j.AfterLedger.IPv6[:shape.rules]...)
  if shape.pending.Kind=="rule"{
   effect=initialInterruptedEffect{Kind:"rule",Name:shape.pending.Name,Present:true}
   if ledger.Verify(first[0],first[1])!=nil{ledger.IPv6=ledger.IPv6[:len(ledger.IPv6)-1];effect.Present=false}
  }
 }else if !historicalRollback{for i,v:=range j.InitialRules{
  if v.Status=="started"{
   if inFlight!=v.Name&&!review{return zero,fmt.Errorf("initial rule requires review: %s",v.Name)}
   if review{
    if effect.Kind!=""{return zero,fmt.Errorf("multiple interrupted effects")}
    effect=initialInterruptedEffect{Kind:"rule",Name:v.Name}
    if ledger.Verify(first[0],first[1])!=nil{
     ledger.IPv6=append(ledger.IPv6,j.AfterLedger.IPv6[i])
     effect.Present=true
    }
   }
   break
  }
  ledger.IPv6=append(ledger.IPv6,j.AfterLedger.IPv6[i])
 }}
 if err=ledger.Verify(first[0],first[1]);err!=nil{return zero,err}
 raw,err:=json.Marshal(first);if err!=nil{return zero,err}
 if err=ctx.Err();err!=nil{return zero,err}
 return CapabilityKernelObservation{ActiveSide:initialObservedSide(j),Active:active,Ledger:ledger,captureDigest:sha256.Sum256(raw),
  Guard4:guards[0],Guard6:guards[1],Cleanup:retired,InitialEffect:effect},nil
}

// A fully attached guarded policy is not a committed policy. Partial
// application is explicitly distinguished from absence of final chains.
func initialObservedSide(j control.CapabilityJournal)string{
 if j.Phase=="capability_initial_rollback"{return "initial_rollback"}
 if j.Phase!="capability_initial_attach"{return "initial_absent"}
 if len(j.InitialAttachments)==3&&j.InitialAttachments[2].Status=="attached"{return "initial_after"}
 return "initial_applying"
}
