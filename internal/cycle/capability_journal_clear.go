package cycle

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// clearCompletedCapabilityJournalLocked is deliberately distinct from
// detached cancellation. It requires a fully completed cleanup journal,
// exact persisted side, integrated independent evidence, both guards
// detached, and absence of every retired chain. No native caller.
// The caller holds the shared control lock throughout.
func clearCompletedCapabilityJournalLocked(ctx context.Context,r CapabilityRecoveryReader,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,now func()int64,maxAge int64,checkpoint func(string)error)error{
	clock:=&capabilityWriteClock{now:now,maxAge:maxAge}
	j,prior,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
	if err!=nil{return err}
	want:=""
	switch j.Phase{
	case "capability_cleanup_after":want="verify_after_cleanup"
	case "capability_cleanup_before":want="verify_before_cleanup"
	default:return fmt.Errorf("final clear outside cleanup")
	}
	if a.Advice!=want{return fmt.Errorf("final clear held: %s",a.Reason)}
	names:=j.CleanupNames()
	if len(names)!=5||len(j.Cleanup)!=len(names){return fmt.Errorf("incomplete cleanup receipts")}
	for i,v:=range j.Cleanup{if v.Name!=names[i]||v.Status!="deleted"{return fmt.Errorf("unconfirmed cleanup receipt")}}
	// InspectCapabilityKernel inside the integrated observer rejects any
	// recreated chain with a deleted receipt and any attached retired chain.
	return removeCapabilityJournalLocked(ctx,r,j,prior,want,expected,runner,target4,target6,independent,clock,checkpoint)
}

// Shared removal primitive: only the phase-specific completed-clear and
// pristine-cancellation checks above/below may call it. Same lock required.
func removeCapabilityJournalLocked(ctx context.Context,r CapabilityRecoveryReader,j control.CapabilityJournal,prior []byte,want,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,clock *capabilityWriteClock,checkpoint func(string)error)error{
 before:=func()error{
  _,again,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
  if err!=nil{return err}
  if a.Advice!=want||!bytes.Equal(again,prior){return fmt.Errorf("final clear evidence changed")}
  return nil
 }
 after:=func()error{
  _,last,err:=r.readSide(j)
  if err!=nil||!bytes.Equal(last,prior){return fmt.Errorf("committed bytes changed after final clear")}
  return nil
 }
 return removeCapabilityJournalFileLocked(ctx,r,j,before,clock.recheck,after,checkpoint)
}

// Common durable removal mechanics only. The phase-specific caller must
// establish ownership, committed side and independent safety as appropriate.
// The caller holds the common control lock. A post-unlink error is ambiguous.
func removeCapabilityJournalFileLocked(ctx context.Context,r CapabilityRecoveryReader,j control.CapabilityJournal,before,check,after func()error,checkpoint func(string)error)error{
 if ctx==nil||before==nil||check==nil||after==nil{return fmt.Errorf("incomplete journal removal boundary")}
 if err:=ctx.Err();err!=nil{return err}
	// Sync the committed parent before discarding the recovery record.
	p,err:=os.Open(filepath.Dir(r.Committed.Path))
	if err!=nil{return err}
	syncErr:=p.Sync()
	closeErr:=p.Close()
	if syncErr!=nil{return syncErr}
	if closeErr!=nil{return closeErr}
	if checkpoint!=nil{if err=checkpoint("before_remove");err!=nil{return err}}
	if err=before();err!=nil{return err}
	raw,err:=control.EncodeCapabilityJournal(j)
	if err!=nil{return err}
	path:=r.Controller.Journal.Path
	current,err:=systemio.ReadStableRegular(path,8<<20,true,false)
	if err!=nil||!bytes.Equal(current,raw){return fmt.Errorf("journal changed before removal")}
	if err=check();err!=nil{return err}
	if err=ctx.Err();err!=nil{return err}
	if err=os.Remove(path);err!=nil{return err}
	// An interruption here can leave the journal absent; report error,
	// never recreate it or assume a second clear is safe.
	if checkpoint!=nil{if err=checkpoint("after_remove");err!=nil{return err}}
	parent,err:=os.Open(filepath.Dir(path))
	if err!=nil{return err}
	syncErr=parent.Sync()
	closeErr=parent.Close()
	if syncErr!=nil{return syncErr}
	if closeErr!=nil{return closeErr}
	if err=capabilityJournalAbsent(path);err!=nil{return err}
	return after()
}
