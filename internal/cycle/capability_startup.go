package cycle

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// Read only the bounded existing state files. Missing and malformed files
// are different outcomes. The ordinary legacy reader still validates all
// schema-1 data; this dispatcher never migrates or creates state.
func capabilityStartupBytes(path string)([]byte,int,error){
	raw,err:=systemio.ReadStableRegular(path,2<<20,true,false)
	if errors.Is(err,os.ErrNotExist){return nil,0,nil}
	if err!=nil{return nil,0,err}
	var header struct{Schema int}
	if err=json.Unmarshal(raw,&header);err!=nil{return nil,0,err}
	return raw,header.Schema,nil
}

// inspectCapabilityStartupLocked is documentary, not kernel admission.
// It recognizes exact schema-2 files before any legacy lifecycle reads,
// even when a completed transaction has already removed its journal.
// The same shared lock is held by inspectLifecycleLocked.
func(g MetadataGate)inspectCapabilityStartupLocked(ctx context.Context,c control.Controller,boot string)(out LifecycleInspection,handled bool,err error){
	out.BootID=boot
	out.Proposal=lifecycle("blocked","capability startup inspection incomplete",false)
	if err=ctx.Err();err!=nil{return out,true,err}
	if filepath.Clean(g.Store.Path)==filepath.Clean(c.Journal.Path){return out,true,fmt.Errorf("state and journal path alias")}
	jraw,js,err:=capabilityStartupBytes(c.Journal.Path)
	if err!=nil{return out,true,err}
	sraw,ss,err:=capabilityStartupBytes(g.Store.Path)
	if err!=nil{return out,true,err}
	if js!=control.CapabilityJournalSchema&&ss!=runtime.CapabilityRecordSchema{return out,false,nil}
	handled=true
	if js==control.CapabilityJournalSchema{
		j,err:=control.DecodeCapabilityJournal(jraw)
		if err!=nil{return out,true,err}
		if j.Identity.BootID!=boot{return out,true,runtime.ErrDifferentBoot}
		r:=CapabilityRecoveryReader{Controller:c,Committed:g.Store}
		if j.Identity.BeforeAbsent {
			if e:=validateInitialCapabilityStages(j);e!=nil{return out,true,e}
			var e error
			if sraw!=nil{return out,true,fmt.Errorf("initial preparation conflicts with committed state")}
			if _,e=capabilityPreparationPrior(r,j);e!=nil{return out,true,e}
			out.PendingDigest,e=control.CapabilityJournalFingerprint(j);if e!=nil{return out,true,e}
			out.PendingPhase=j.Phase
			out.Proposal=lifecycle("blocked","initial capability preparation pending; execution not enabled",false)
		}else{
		if err=ValidateCapabilityJournal(j);err!=nil{return out,true,err}
		side,actual,err:=r.readSide(j)
		if err!=nil||!bytes.Equal(actual,sraw){return out,true,fmt.Errorf("capability pending committed side unavailable: %v",err)}
		d,err:=control.CapabilityJournalFingerprint(j)
		if err!=nil{return out,true,err}
		out.PendingPhase=j.Phase
		out.PendingDigest=d
		out.CommittedDigest=side
		e,err:=runtime.DecodeCapabilityTransition(j.Envelope)
		if err!=nil{return out,true,err}
		out.CommittedIntentFingerprint=e.Request.Binding.IntentFingerprint
		out.Proposal=lifecycle("blocked","capability transaction pending; dedicated recovery not enabled",false)
		}
	}else{
		// A schema-2 committed record is not permission to bootstrap,
		// even if the journal is absent. Any existing other journal is
		// a conflict, never interpreted as an absent transaction.
		if jraw!=nil{return out,true,fmt.Errorf("capability committed state conflicts with other journal schema")}
		st,err:=runtime.DecodeCapabilityRecord(sraw)
		if err!=nil{return out,true,err}
		if st.BootID!=boot{return out,true,runtime.ErrDifferentBoot}
		out.CommittedDigest,err=runtime.CapabilityRecordDigest(st)
		if err!=nil{return out,true,err}
		out.CommittedIntentFingerprint=st.IntentFingerprint
		out.Proposal=lifecycle("blocked","capability committed state present; native lifecycle not enabled",false)
	}
	// Recheck both files and boot before returning a documentary hold.
	again,_,err:=capabilityStartupBytes(c.Journal.Path)
	if err!=nil||!bytes.Equal(again,jraw){return out,true,fmt.Errorf("journal changed during startup inspection")}
	last,_,err:=capabilityStartupBytes(g.Store.Path)
	if err!=nil||!bytes.Equal(last,sraw){return out,true,fmt.Errorf("committed state changed during startup inspection")}
	b,err:=runtime.BootID(g.Files)
	if err!=nil{return out,true,err}
	if b!=boot{return out,true,runtime.ErrDifferentBoot}
	if out.PendingPhase=="capability_initial_prepare"||out.PendingPhase=="capability_initial_guard"||out.PendingPhase=="capability_initial_cancel"||out.PendingPhase=="capability_initial_return"||out.PendingPhase=="capability_initial_return_cleanup"||out.PendingPhase=="capability_initial_rules"||out.PendingPhase=="capability_initial_attach"||out.PendingPhase=="capability_initial_rollback" {
		if err=capabilityJournalAbsent(g.Store.Path);err!=nil{return out,true,err}
	}
	if err=ctx.Err();err!=nil{return out,true,err}
	return out,true,nil
}
