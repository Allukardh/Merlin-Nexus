package cycle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runlock"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// advanceCapabilityJournalFile is an isolated documentary write boundary.
// It has no production caller, native backend or CLI entrypoint. The caller
// must separately establish actual receipt/phase evidence before any future
// operational integration. A successful write grants no apply authority.
// It can advance only an existing schema-2 journal, by one canonical step.
func advanceCapabilityJournalFile(ctx context.Context,c control.Controller,expected string,step CapabilityJournalStep,now int64)(out control.CapabilityJournal,err error){
	if ctx==nil||expected==""||c.Journal.Path==""||c.LockPath==""||
		filepath.Clean(c.Journal.Path)==filepath.Clean(c.LockPath){
		return out,fmt.Errorf("invalid capability journal write boundary")
	}
	if err=ctx.Err();err!=nil{return out,err}
	// Check the existing journal and its private parent before acquiring
	// a lock: never create a journal directory on a missing transaction.
	if err=capabilityJournalPrivateParent(c.Journal.Path);err!=nil{return out,err}
	if _,err=systemio.ReadStableRegular(c.Journal.Path,8<<20,true,false);err!=nil{return out,err}
	// Reject direct lock aliases and final symlinks before flock. Parent
	// paths must be trusted as in the existing controller contract.
	if fi,e:=os.Lstat(c.LockPath);e==nil{
		if !fi.Mode().IsRegular()||fi.Mode().Perm()&0077!=0{return out,fmt.Errorf("invalid control lock shape")}
		ji,e:=os.Lstat(c.Journal.Path)
		if e!=nil||os.SameFile(fi,ji){return out,fmt.Errorf("journal aliases control lock")}
	}else if !errors.Is(e,os.ErrNotExist){return out,e}
	lock,err:=runlock.Acquire(c.LockPath)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,lock.Release());if err!=nil{out=control.CapabilityJournal{}}}()
	return advanceCapabilityJournalFileLocked(ctx,c.Journal,expected,step,now)
}

// Caller must hold the shared control lock throughout. This function is
// intentionally private; a future controller must bind independent evidence
// and the committed side within that same lock before requesting a write.
func advanceCapabilityJournalFileLocked(ctx context.Context,s control.Store,expected string,step CapabilityJournalStep,now int64)(control.CapabilityJournal,error){
	return advanceCapabilityJournalFileWithCheckpoints(ctx,s,expected,step,now,nil)
}

// The optional per-call checkpoint is used only by tests to model
// interruption at exact write boundaries. No global fault state or public
// option; the ordinary writer always supplies nil.
func advanceCapabilityJournalFileWithCheckpoints(ctx context.Context,s control.Store,expected string,step CapabilityJournalStep,now int64,checkpoint func(string)error)(control.CapabilityJournal,error){
	var zero control.CapabilityJournal
	if err:=ctx.Err();err!=nil{return zero,err}
	if err:=capabilityJournalPrivateParent(s.Path);err!=nil{return zero,err}
	current,err:=s.LoadCapability()
	if err!=nil{return zero,err}
	if current==nil{return zero,fmt.Errorf("capability journal absent")}
	next,err:=AdvanceCapabilityJournal(*current,expected,step,now)
	if err!=nil{return zero,err}
	priorRaw,err:=control.EncodeCapabilityJournal(*current)
	if err!=nil{return zero,err}
	nextRaw,err:=control.EncodeCapabilityJournal(next)
	if err!=nil{return zero,err}
	dir:=filepath.Dir(s.Path)
	f,err:=os.CreateTemp(dir,".capability-journal-*")
	if err!=nil{return zero,err}
	tmp:=f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _,err=f.Write(nextRaw);err!=nil{return zero,err}
	if err=f.Sync();err!=nil{return zero,err}
	if err=f.Close();err!=nil{return zero,err}
	if checkpoint!=nil{if err=checkpoint("before_replace");err!=nil{return zero,err}}
	// Recheck canonical bytes and parent just before rename. The lock
	// serializes cooperating writers; this is not protection against
	// privileged/same-UID concurrent replacement of trusted parent paths.
	if err=ctx.Err();err!=nil{return zero,err}
	if err=capabilityJournalPrivateParent(s.Path);err!=nil{return zero,err}
	again,err:=systemio.ReadStableRegular(s.Path,8<<20,true,false)
	if err!=nil{return zero,err}
	if !bytes.Equal(again,priorRaw){return zero,fmt.Errorf("capability journal changed before replacement")}
	if err=os.Rename(tmp,s.Path);err!=nil{return zero,err}
	if checkpoint!=nil{if err=checkpoint("after_replace");err!=nil{return zero,err}}
	// Errors after rename are ambiguous: do not return a successful
	// record, undo, clear, or retry. Re-observe the actual file.
	parent,err:=os.Open(dir)
	if err!=nil{return zero,err}
	syncErr:=parent.Sync()
	closeErr:=parent.Close()
	if err=errors.Join(syncErr,closeErr);err!=nil{return zero,err}
	if checkpoint!=nil{if err=checkpoint("after_sync");err!=nil{return zero,err}}
	raw,err:=systemio.ReadStableRegular(s.Path,8<<20,true,false)
	if err!=nil{return zero,err}
	if !bytes.Equal(raw,nextRaw){return zero,fmt.Errorf("capability journal readback mismatch")}
	return next,nil
}
func capabilityJournalPrivateParent(path string)error{
	if path==""{return fmt.Errorf("empty capability journal path")}
	fi,err:=os.Lstat(filepath.Dir(path))
	if err!=nil{return err}
	if !fi.IsDir()||fi.Mode().Perm()&0077!=0{return fmt.Errorf("capability journal parent not private")}
	return nil
}
