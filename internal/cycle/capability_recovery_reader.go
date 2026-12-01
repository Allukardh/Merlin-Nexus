package cycle

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// CapabilityAudit is an explicit read-only observation boundary. No native
// implementation is provided. The observer must independently collect boot,
// intent, profile, live ownership/order, fresh health and containment proof.
// It must not write, acquire the lock recursively, or run slow probes while
// holding it. Caller assertions are not inherently evidence.
type CapabilityAudit func() (runtime.CapabilityRecoveryObservation,error)

type CapabilityRecoveryReader struct {
	Controller control.Controller
	Committed runtime.Store
}

// Observe holds the existing shared lock, reads the exact typed journal and
// committed side, obtains an independent audit, and rereads both files before
// returning advisory assessment only. No production writer consumes this.
func (r CapabilityRecoveryReader) Observe(expected string, audit CapabilityAudit, now,maxAge int64) (out runtime.CapabilityRecoveryAssessment,err error) {
	if audit==nil { return out,fmt.Errorf("explicit audit required") }
	return r.observeBound(expected,func(_ control.CapabilityJournal)(runtime.CapabilityRecoveryObservation,error){return audit()},now,maxAge)
}

// observeBound passes the actual locked journal to internal observation adapters.
func (r CapabilityRecoveryReader) observeBound(expected string, audit func(control.CapabilityJournal)(runtime.CapabilityRecoveryObservation,error), now,maxAge int64) (out runtime.CapabilityRecoveryAssessment,err error) {
	if expected==""||audit==nil||r.Committed.Path==""||r.Committed.Path==r.Controller.Journal.Path {
		return out,fmt.Errorf("explicit recovery observation inputs required")
	}
	lock,err:=runlock.Acquire(r.Controller.LockPath)
	if err!=nil { return out,err }
	defer func(){ err=errors.Join(err,lock.Release());if err!=nil { out=runtime.CapabilityRecoveryAssessment{} } }()
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil { return out,err }
	if j==nil { return out,fmt.Errorf("capability journal absent") }
	if err=ValidateCapabilityJournal(*j);err!=nil { return out,err }
	digest,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil { return out,err }
	if digest!=expected { return out,fmt.Errorf("observed journal changed") }
	side,first,err:=r.readSide(*j)
	if err!=nil { return out,err }
	o,err:=audit(*j)
	if err!=nil { return out,err }
	// The adapter binds these documentary fields itself, not from the audit.
	phase,err:=capabilityObservationPhase(*j,o)
	if err!=nil { return out,err }
	o.Phase=phase
	o.ExpectedAfterDigest=j.Identity.AfterDigest
	o.EnvelopeDigest=j.EnvelopeDigest
	o.CommittedDigest=side
	if o.ObservedUnix<j.UpdatedUnix { return out,fmt.Errorf("audit predates journal") }
	again,err:=r.Controller.Journal.LoadCapability()
	if err!=nil { return out,err }
	if again==nil { return out,fmt.Errorf("journal disappeared during audit") }
	d,err:=control.CapabilityJournalFingerprint(*again)
	if err!=nil { return out,err }
	if d!=digest { return out,fmt.Errorf("journal changed during audit") }
	nextSide,last,err:=r.readSide(*j)
	if err!=nil { return out,err }
	if nextSide!=side||!bytes.Equal(first,last) { return out,fmt.Errorf("committed bytes changed during audit") }
	// An incomplete creation receipt is not proof of ownership, even
	// when the independent audit observes a matching object. A guard
	// that attached immediately before a crash is likewise not a
	// confirmed historical receipt. Keep these windows review-only.
	if j.Phase=="capability_prepare" && len(j.Stages)>0 && j.Stages[len(j.Stages)-1].Status!="created_complete" {
		return runtime.CapabilityRecoveryAssessment{Advice:"hold_for_review",Reason:"incomplete_stage_receipt"},nil
	}
	if j.Phase=="capability_guard" && (len(j.Guards)!=2 || j.Guards[1].Status!="attached") {
		return runtime.CapabilityRecoveryAssessment{Advice:"hold_for_review",Reason:"incomplete_guard_receipts"},nil
	}
	return runtime.AssessCapabilityRecovery(j.Envelope,o,now,maxAge),nil
}

// Accept legacy Store.Save's indented JSON, or exact canonical schema-2
// bytes. Compare reconstructed canonical bytes, not just a claimed digest.
// This reader grants no authority to write either schema.
func (r CapabilityRecoveryReader) readSide(j control.CapabilityJournal) (string,[]byte,error) {
	raw,err:=systemio.ReadStableRegular(r.Committed.Path,2<<20,true,false)
	if err!=nil { return "",nil,err }
	canonical,err:=canonicalCapabilityCommittedBytes(raw)
	if err!=nil{return "",nil,err}
	if bytes.Equal(canonical,j.Before) { return j.Identity.BeforeDigest,raw,nil }
	if bytes.Equal(canonical,j.After) { return j.Identity.AfterDigest,raw,nil }
	return "",nil,fmt.Errorf("committed state matches neither journal side")
}

// canonicalCapabilityCommittedBytes is shared by recovery and planning.
// The original file bytes remain the caller's exact read/recheck evidence.
func canonicalCapabilityCommittedBytes(raw []byte)([]byte,error){
	if len(raw)==0||len(raw)>2<<20{return nil,fmt.Errorf("invalid committed record length")}
	var err error
	var header struct{Schema int}
	if err=json.Unmarshal(raw,&header);err!=nil { return nil,err }
	var canonical []byte
	switch header.Schema {
	case runtime.Schema:
		var old runtime.Record
		if err=json.Unmarshal(raw,&old);err!=nil { return nil,err }
		if err=old.Validate();err!=nil { return nil,err }
		canonical,err=json.Marshal(old)
		if err!=nil { return nil,err }
		var compact bytes.Buffer
		if err=json.Compact(&compact,raw);err!=nil { return nil,err }
		if !bytes.Equal(compact.Bytes(),canonical) { return nil,fmt.Errorf("unexpected legacy record encoding") }
	case runtime.CapabilityRecordSchema:
		if _,err=runtime.DecodeCapabilityRecord(raw);err!=nil { return nil,err }
		canonical=raw
	default:return nil,fmt.Errorf("unsupported committed schema")
	}
	return canonical,nil
}

func capabilityObservationPhase(j control.CapabilityJournal,o runtime.CapabilityRecoveryObservation) (runtime.CapabilityRecoveryPhase,error) {
	// Historical receipts constrain live observations; a started receipt
	// does not prove completion. Unknown/partial attachment stays held.
	for i,g:=range []runtime.CapabilityGuardState{o.Guard4,o.Guard6} {
		if i<len(j.Releases) {
			if j.Releases[i].Status=="detached"&&g!=runtime.CapabilityGuardDetached { return "",fmt.Errorf("release receipt contradicts audit") }
			continue
		}
		if i<len(j.Guards)&&j.Guards[i].Status=="attached"&&g!=runtime.CapabilityGuardAttached {
			return "",fmt.Errorf("guard receipt contradicts audit")
		}
		if i>=len(j.Guards)&&g!=runtime.CapabilityGuardDetached { return "",fmt.Errorf("unrecorded guard") }
	}
	switch j.Phase {
	case "capability_prepare":return runtime.CapabilityPrepared,nil
	case "capability_guard":return runtime.CapabilityGuarded,nil
	case "capability_apply","capability_verify":return runtime.CapabilityApplying,nil
	case "capability_persist":return runtime.CapabilityPersisting,nil
	case "capability_rollback":return runtime.CapabilityRollback,nil
	case "capability_release_after":return runtime.CapabilityReleaseAfter,nil
	case "capability_release_before":return runtime.CapabilityReleaseBefore,nil
	case "capability_cleanup_after":return runtime.CapabilityCleanupAfter,nil
	case "capability_cleanup_before":return runtime.CapabilityCleanupBefore,nil
	}
	return "",fmt.Errorf("unsupported observation phase")
}
