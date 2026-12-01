package cycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// A trusted read-only observer must independently establish the exact
// unchanged policy, actual ownership and path/containment safety. This
// seam is not the observer itself and must never accept external claims.
type capabilityStateOnlyEvidence struct{
	CommittedDigest,EnvelopeDigest string
	BootID,IntentFingerprint,ProfileFingerprint string
	ObservedUnix int64
	ScopeComplete,PolicyExact,PathSafe,ContainmentSafe bool
}

type capabilityStateOnlyAudit func(context.Context,string,string)(capabilityStateOnlyEvidence,error)

// persistCapabilityStateOnlyLocked accepts only the exact reconstructed
// no-policy-change successor. Caller holds the common lock throughout.
// No journal is created or removed, no native commands are executed.
// An existing exact successor is synced/re-observed, never rewritten.
func persistCapabilityStateOnlyLocked(ctx context.Context,r CapabilityRecoveryReader,priorRaw,envelope []byte,audit capabilityStateOnlyAudit,now func()int64,maxAge int64,checkpoint func(string)error)error{
	if ctx==nil||audit==nil||now==nil||maxAge<=0||maxAge>900{return fmt.Errorf("explicit bounded state-only audit required")}
	if err:=ctx.Err();err!=nil{return err}
	prior,e:=runtime.DecodeCapabilityRecord(priorRaw);if e!=nil{return e}
	next,e:=runtime.PrepareCapabilityStateOnly(prior,envelope);if e!=nil{return e}
	nextRaw,e:=runtime.EncodeCapabilityRecord(next);if e!=nil{return e}
	oldDigest,e:=runtime.CapabilityRecordDigest(prior);if e!=nil{return e}
	nextDigest,e:=runtime.CapabilityRecordDigest(next);if e!=nil{return e}
	ed:=fmt.Sprintf("%x",sha256.Sum256(envelope))
	path,jpath,lpath:=r.Committed.Path,r.Controller.Journal.Path,r.Controller.LockPath
	if path==""||jpath==""||lpath==""{return fmt.Errorf("explicit state-only paths required")}
	for _,pair:=range [][2]string{{path,jpath},{path,lpath},{jpath,lpath}}{
		if filepath.Clean(pair[0])==filepath.Clean(pair[1]){return fmt.Errorf("state-only path alias")}
	}
	read:=func()([]byte,error){
		if err:=capabilityJournalPrivateParent(path);err!=nil{return nil,err}
		if err:=capabilityJournalPrivateParent(jpath);err!=nil{return nil,err}
		if err:=capabilityJournalAbsent(jpath);err!=nil{return nil,err}
		li,err:=os.Lstat(lpath)
		if err!=nil||!li.Mode().IsRegular()||li.Mode().Perm()&0077!=0{return nil,fmt.Errorf("invalid state-only lock shape")}
		si,err:=os.Lstat(path)
		if err!=nil||os.SameFile(li,si){return nil,fmt.Errorf("state-only committed/lock alias or missing record")}
		return systemio.ReadStableRegular(path,2<<20,true,false)
	}
	clock:=&capabilityWriteClock{now:now,maxAge:maxAge}
	fresh:=func(n int64)error{
		if n<next.CommittedUnix||n-next.LastSampleUnix>maxAge{return fmt.Errorf("state-only sample expired or clock regressed")}
		return nil
	}
	observe:=func(want []byte,digest string)error{
		start,err:=clock.sample();if err!=nil{return err}
		if err=fresh(start);err!=nil{return err}
		first,err:=read()
		if err!=nil||!bytes.Equal(first,want){return fmt.Errorf("state-only committed bytes changed: %v",err)}
		v,err:=audit(ctx,digest,ed);if err!=nil{return err}
		if v.CommittedDigest!=digest||v.EnvelopeDigest!=ed||v.BootID!=prior.BootID||
			v.IntentFingerprint!=prior.IntentFingerprint||v.ProfileFingerprint!=prior.ProfileFingerprint||
			!v.ScopeComplete||!v.PolicyExact||!v.PathSafe||!v.ContainmentSafe{
			return fmt.Errorf("state-only independent evidence mismatch")
		}
		last,err:=read()
		if err!=nil||!bytes.Equal(last,first){return fmt.Errorf("state-only record or journal changed during audit: %v",err)}
		end,err:=clock.sample();if err!=nil{return err}
		if err=fresh(end);err!=nil{return err}
		if end-start>maxAge||v.ObservedUnix<next.CommittedUnix||v.ObservedUnix>end||end-v.ObservedUnix>maxAge{
			return fmt.Errorf("state-only independent audit expired or inconsistent")
		}
		clock.observed=v.ObservedUnix
		return ctx.Err()
	}
	actual,e:=read();if e!=nil{return e}
	if bytes.Equal(actual,nextRaw){
		if e=observe(nextRaw,nextDigest);e!=nil{return e}
		if e=syncCapabilityCommittedParent(path);e!=nil{return e}
		return observe(nextRaw,nextDigest)
	}
	if !bytes.Equal(actual,priorRaw){return fmt.Errorf("state-only record matches neither exact side")}
	if e=observe(priorRaw,oldDigest);e!=nil{return e}
	return replaceCapabilityCommittedLocked(ctx,path,nextRaw,checkpoint,func()error{
		if err:=observe(priorRaw,oldDigest);err!=nil{return err}
		if err:=clock.recheck();err!=nil{return err}
		return fresh(clock.last)
	},func()error{return observe(nextRaw,nextDigest)})
}
