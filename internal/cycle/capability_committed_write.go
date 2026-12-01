package cycle

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// capabilityWriteObservationLocked binds the integrated independent audit
// to the exact current journal and committed bytes, under the caller's
// existing control lock. No new lock or operational caller is introduced.
func capabilityWriteObservationLocked(ctx context.Context,r CapabilityRecoveryReader,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,clock *capabilityWriteClock)(control.CapabilityJournal,[]byte,runtime.CapabilityRecoveryAssessment,error){
	var zero control.CapabilityJournal
	var no runtime.CapabilityRecoveryAssessment
	fail:=func(err error)(control.CapabilityJournal,[]byte,runtime.CapabilityRecoveryAssessment,error){return zero,nil,no,err}
	if ctx==nil||expected==""||runner==nil||independent==nil||r.Controller.Journal.Path==""||r.Committed.Path==""||filepath.Clean(r.Controller.Journal.Path)==filepath.Clean(r.Committed.Path){return fail(fmt.Errorf("invalid write observation inputs"))}
	if err:=ctx.Err();err!=nil{return fail(err)}
	start,err:=clock.sample()
	if err!=nil{return fail(err)}
	if err:=capabilityJournalPrivateParent(r.Controller.Journal.Path);err!=nil{return fail(err)}
	if err:=capabilityJournalPrivateParent(r.Committed.Path);err!=nil{return fail(err)}
	ji,err:=os.Lstat(r.Controller.Journal.Path);if err!=nil{return fail(err)}
	si,err:=os.Lstat(r.Committed.Path);if err!=nil{return fail(err)}
	if os.SameFile(ji,si){return fail(fmt.Errorf("journal aliases committed state"))}
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return fail(fmt.Errorf("capability journal unavailable: %v",err))}
	if err=ValidateCapabilityJournal(*j);err!=nil{return fail(err)}
	fp,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||fp!=expected{return fail(fmt.Errorf("stale capability journal"))}
	side,raw,err:=r.readSide(*j)
	if err!=nil{return fail(err)}
	o,err:=observeCapabilityIntegratedLocked(ctx,*j,expected,runner,target4,target6,independent)
	if err!=nil{return fail(err)}
	o.Phase,err=capabilityObservationPhase(*j,o)
	if err!=nil{return fail(err)}
	o.ExpectedAfterDigest=j.Identity.AfterDigest
	o.EnvelopeDigest=j.EnvelopeDigest
	o.CommittedDigest=side
	if o.ObservedUnix<j.UpdatedUnix{return fail(fmt.Errorf("audit predates journal"))}
	again,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||again==nil{return fail(fmt.Errorf("journal disappeared during write audit"))}
	fp,err=control.CapabilityJournalFingerprint(*again)
	if err!=nil||fp!=expected{return fail(fmt.Errorf("journal changed during write audit"))}
	other,last,err:=r.readSide(*j)
	if err!=nil||other!=side||!bytes.Equal(last,raw){return fail(fmt.Errorf("committed bytes changed during write audit"))}
	if err=ctx.Err();err!=nil{return fail(err)}
	end,err:=clock.sample()
	if err!=nil{return fail(err)}
	if end-start>clock.maxAge{return fail(fmt.Errorf("write audit exceeded freshness window"))}
	a:=runtime.AssessCapabilityRecovery(j.Envelope,o,end,clock.maxAge)
	clock.observed=o.ObservedUnix
	return *j,raw,a,nil
}

// persistCapabilityCommittedLocked writes only the exact journal.After
// bytes, in capability_persist, after integrated observation. The prior
// file must exist. A known already-persisted successor is re-observed and
// accepted without a second write. No release or journal advance here.
// No production caller; caller must hold the shared control lock.
func persistCapabilityCommittedLocked(ctx context.Context,r CapabilityRecoveryReader,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,now func()int64,maxAge int64,checkpoint func(string)error)error{
	clock:=&capabilityWriteClock{now:now,maxAge:maxAge}
	j,prior,assessment,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
	if err!=nil{return err}
	if j.Phase!="capability_persist"{return fmt.Errorf("committed write outside persist phase")}
	if assessment.Advice=="verify_after_release"{
		// A preceding invocation may have returned after rename but
		// before directory sync. Do not rewrite; sync and re-observe.
		if err=syncCapabilityCommittedParent(r.Committed.Path);err!=nil{return err}
		_,again,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
		if err!=nil{return err}
		if a.Advice!="verify_after_release"||!bytes.Equal(prior,again){return fmt.Errorf("already persisted evidence changed")}
		return nil
	}
	if assessment.Advice!="verify_persist_retry"{return fmt.Errorf("committed write held: %s",assessment.Reason)}
	return replaceCapabilityCommittedLocked(ctx,r.Committed.Path,j.After,checkpoint,func()error{
		_,again,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
		if err!=nil{return err}
		if a.Advice!="verify_persist_retry"||!bytes.Equal(prior,again){return fmt.Errorf("committed write evidence changed")}
		return clock.recheck()
	},func()error{
		_,_,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
		if err!=nil{return err}
		if a.Advice!="verify_after_release"{return fmt.Errorf("persisted state requires review: %s",a.Reason)}
		return nil
	})
}

// replaceCapabilityCommittedLocked shares only the durable file mechanism.
// Admission and exact prior/after observations remain with each caller.
// Errors after rename are ambiguous and must be resolved by re-observation.
func replaceCapabilityCommittedLocked(ctx context.Context,path string,next []byte,checkpoint func(string)error,before,after func()error)error{
	if ctx==nil||before==nil||after==nil||len(next)==0||len(next)>2<<20{return fmt.Errorf("invalid committed replacement")}
	if err:=ctx.Err();err!=nil{return err}
	if err:=capabilityJournalPrivateParent(path);err!=nil{return err}
	dir:=filepath.Dir(path)
	f,err:=os.CreateTemp(dir,".capability-committed-*")
	if err!=nil{return err}
	tmp:=f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	if _,err=f.Write(next);err!=nil{return err}
	if err=f.Sync();err!=nil{return err}
	if err=f.Close();err!=nil{return err}
	if checkpoint!=nil{if err=checkpoint("before_replace");err!=nil{return err}}
	if err=capabilityJournalPrivateParent(path);err!=nil{return err}
	if err=before();err!=nil{return err}
	if err=ctx.Err();err!=nil{return err}
	if err=os.Rename(tmp,path);err!=nil{return err}
	if checkpoint!=nil{if err=checkpoint("after_replace");err!=nil{return err}}
	if err=syncCapabilityCommittedParent(path);err!=nil{return err}
	got,err:=systemio.ReadStableRegular(path,2<<20,true,false)
	if err!=nil||!bytes.Equal(got,next){return fmt.Errorf("committed write readback mismatch")}
	return after()
}

func syncCapabilityCommittedParent(path string)error{
	parent,err:=os.Open(filepath.Dir(path))
	if err!=nil{return err}
	syncErr:=parent.Sync()
	closeErr:=parent.Close()
	if syncErr!=nil{return syncErr}
	return closeErr
}
