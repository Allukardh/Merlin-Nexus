package cycle

import (
	"fmt"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
)

// CapabilityJournalStep describes a proposed documentary change, not a
// kernel operation or evidence. A live adapter must verify every receipt.
type CapabilityJournalStep struct {
	Kind, Phase, Name, Status string
}

// AdvanceCapabilityJournal is pure. It checks the exact observed journal
// identity and advances one receipt or phase, never the immutable payload.
func AdvanceCapabilityJournal(current control.CapabilityJournal, observed string, step CapabilityJournalStep, now int64) (control.CapabilityJournal,error) {
	var zero control.CapabilityJournal
	if err:=ValidateCapabilityJournal(current);err!=nil { return zero,err }
	digest,err:=control.CapabilityJournalFingerprint(current)
	if err!=nil { return zero,err }
	if digest!=observed||now<current.UpdatedUnix { return zero,fmt.Errorf("stale journal identity or timestamp") }
	raw,err:=control.EncodeCapabilityJournal(current)
	if err!=nil { return zero,err }
	next,err:=control.DecodeCapabilityJournal(raw)
	if err!=nil { return zero,err }
	next.UpdatedUnix=now
	switch step.Kind {
	case "phase":
		if step.Name!=""||step.Status!=""||!capabilityPhaseEdge(current.Phase,step.Phase) {
			return zero,fmt.Errorf("invalid capability phase edge")
		}
		next.Phase=step.Phase
	case "stage","guard","release","cleanup":
		if step.Phase!=""||step.Name=="" { return zero,fmt.Errorf("invalid receipt step") }
		var receipts *[]control.StageEvidence
		var names,done []string
		switch step.Kind {
		case "stage":
			if current.Phase!="capability_prepare" { return zero,fmt.Errorf("stage outside preparation") }
			receipts=&next.Stages
			for _,c:=range next.Firewall.After.Final { names=append(names,c.Name) }
			for _,c:=range next.Firewall.After.Temporary { names=append(names,c.Name) }
			done=[]string{"created_complete","created_partial","uncertain"}
		case "guard":
			if current.Phase!="capability_guard" { return zero,fmt.Errorf("attachment outside guard phase") }
			receipts=&next.Guards
			for _,c:=range next.Firewall.After.Temporary { names=append(names,c.Name) }
			done=[]string{"attached"}
		case "release":
			if current.Phase!="capability_release_after"&&current.Phase!="capability_release_before" {
				return zero,fmt.Errorf("detachment outside release phase")
			}
			receipts=&next.Releases
			for _,c:=range next.Firewall.After.Temporary { names=append(names,c.Name) }
			done=[]string{"detached"}
		case "cleanup":
			names=next.CleanupNames()
			if len(names)!=5{return zero,fmt.Errorf("cleanup outside cleanup phase")}
			receipts=&next.Cleanup
			done=[]string{"deleted"}
		}
		if err=advanceCapabilityReceipt(receipts,names,done,step);err!=nil { return zero,err }
	default:return zero,fmt.Errorf("unknown journal step")
	}
	if err=ValidateCapabilityJournal(next);err!=nil { return zero,err }
	return next,nil
}

func capabilityPhaseEdge(from,to string) bool {
	switch from {
	case "capability_prepare":return to=="capability_guard"
	case "capability_guard":return to=="capability_apply"||to=="capability_rollback"
	case "capability_apply":return to=="capability_verify"||to=="capability_rollback"
	case "capability_verify":return to=="capability_persist"||to=="capability_rollback"
	case "capability_persist":return to=="capability_release_after"
	case "capability_rollback":return to=="capability_release_before"
	case "capability_release_after":return to=="capability_cleanup_after"
	case "capability_release_before":return to=="capability_cleanup_before"
	}
	return false
}

func advanceCapabilityReceipt(receipts *[]control.StageEvidence,names,done []string,step CapabilityJournalStep) error {
	r:=*receipts
	if step.Status=="started" {
		if len(r)>=len(names)||step.Name!=names[len(r)]||(len(r)>0&&r[len(r)-1].Status!=done[0]) {
			return fmt.Errorf("unexpected receipt start")
		}
		*receipts=append(r,control.StageEvidence{Name:step.Name,Status:step.Status})
		return nil
	}
	valid:=false
	for _,v:=range done { if step.Status==v { valid=true } }
	if !valid||len(r)==0||r[len(r)-1].Name!=step.Name||r[len(r)-1].Status!="started" {
		return fmt.Errorf("unexpected receipt confirmation")
	}
	r[len(r)-1].Status=step.Status
	return nil
}
