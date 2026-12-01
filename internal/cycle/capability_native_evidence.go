package cycle

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// bindCapabilityNativeEvidenceLocked augments the existing integrated
// evidence contract with actual native structural reads. The separate
// trusted callback must still establish path safety, firewall interaction
// and containment; it may only read already collected bounded evidence,
// never run slow probes or acquire this lock. No native packet producer
// or execution permission is created by this adapter.
func(g MetadataGate)bindCapabilityNativeEvidenceLocked(j control.CapabilityJournal,p config.AdaptiveProfile,independent CapabilityIndependentReader,maxAge int64)CapabilityIndependentReader{
	return func(ctx context.Context,expected,side string)(CapabilityIndependentEvidence,error){
		var zero CapabilityIndependentEvidence
		if ctx==nil||g.Clock==nil||independent==nil||maxAge<=0||maxAge>900{return zero,fmt.Errorf("explicit independent evidence and freshness required")}
		start:=g.Clock().Unix()
		if start<j.UpdatedUnix{return zero,fmt.Errorf("native proof predates journal")}
		var v CapabilityIndependentEvidence
		last,err:=g.inspectCapabilityNativeScopeBetweenLocked(ctx,j,expected,p,side,func(observed int64)error{
			if observed<start{return fmt.Errorf("native observation clock regressed")}
			var e error
			v,e=independent(ctx,expected,side)
			return e
		})
		if err!=nil{return zero,err}
		if v.JournalFingerprint!=expected||v.ActiveSide!=side||v.BootID!=last.BootID||v.IntentFingerprint!=last.IntentFingerprint||v.ProfileFingerprint!=last.ProfileFingerprint{return zero,fmt.Errorf("independent proof differs from actual native scope")}
		now:=g.Clock().Unix()
		if now<last.ObservedUnix||now-start>maxAge||v.ObservedUnix<j.UpdatedUnix||v.ObservedUnix>now||now-v.ObservedUnix>maxAge{return zero,fmt.Errorf("independent proof expired or inconsistent")}
		if err=ctx.Err();err!=nil{return zero,err}
		// Never refresh the original independent observation timestamp
		// or turn a false safety assertion into a true one.
		return v,nil
	}
}

// observeCapabilityNative is a private advisory composition of the
// existing locked recovery reader, native scope and route/kernel checks.
// It uses the same runner for structural and integrated observations.
// No production dispatcher calls it.
func(g MetadataGate)observeCapabilityNative(ctx context.Context,r CapabilityRecoveryReader,p config.AdaptiveProfile,expected,target4,target6 string,independent CapabilityIndependentReader,now,maxAge int64)(runtime.CapabilityRecoveryAssessment,error){
	if ctx==nil||g.Runner==nil||g.Clock==nil||independent==nil||maxAge<=0{return runtime.CapabilityRecoveryAssessment{},fmt.Errorf("explicit native observation adapters required")}
	return r.observeBound(expected,func(j control.CapabilityJournal)(runtime.CapabilityRecoveryObservation,error){
		return observeCapabilityIntegratedLocked(ctx,j,expected,g.Runner,target4,target6,g.bindCapabilityNativeEvidenceLocked(j,p,independent,maxAge))
	},now,maxAge)
}

// nativeCapabilityJournalAuditLocked binds the actual current journal to
// the same store and clock used by the existing durable write/retirement
// checks. Caller holds the existing control lock; each effect boundary
// must call again with the current receipt fingerprint. No native writer,
// probe, release or cleanup command is admitted by this adapter.
func(g MetadataGate)nativeCapabilityJournalAuditLocked(ctx context.Context,r CapabilityRecoveryReader,p config.AdaptiveProfile,expected string,independent CapabilityIndependentReader,maxAge int64)(CapabilityIndependentReader,error){
	if ctx==nil||g.Runner==nil||g.Files==nil||g.Clock==nil||independent==nil||maxAge<=0||maxAge>900||expected==""||
		g.Store.Path==""||r.Committed.Path==""||r.Controller.Journal.Path==""||
		filepath.Clean(g.Store.Path)!=filepath.Clean(r.Committed.Path){
		return nil,fmt.Errorf("native journal audit store or adapters mismatch")
	}
	if err:=ctx.Err();err!=nil{return nil,err}
	j,err:=r.Controller.Journal.LoadCapability()
	if err!=nil||j==nil{return nil,fmt.Errorf("native journal unavailable: %v",err)}
	if err=ValidateCapabilityJournal(*j);err!=nil{return nil,err}
	d,err:=control.CapabilityJournalFingerprint(*j)
	if err!=nil||d!=expected{return nil,fmt.Errorf("native journal audit fingerprint mismatch")}
	return g.bindCapabilityNativeEvidenceLocked(*j,p,independent,maxAge),nil
}

// Private compositions only; independent packet proof is still mandatory.
// Reuse the existing guarded committed writer and retirement gate, rather
// than implement another transactional controller.
func(g MetadataGate)persistNativeCapabilityCommittedLocked(ctx context.Context,r CapabilityRecoveryReader,p config.AdaptiveProfile,expected,target4,target6 string,independent CapabilityIndependentReader,maxAge int64,checkpoint func(string)error)error{
	audit,err:=g.nativeCapabilityJournalAuditLocked(ctx,r,p,expected,independent,maxAge)
	if err!=nil{return err}
	return persistCapabilityCommittedLocked(ctx,r,expected,g.Runner,target4,target6,audit,func()int64{return g.Clock().Unix()},maxAge,checkpoint)
}

func(g MetadataGate)requireNativeCapabilityRetirementLocked(ctx context.Context,r CapabilityRecoveryReader,p config.AdaptiveProfile,expected,target4,target6 string,independent CapabilityIndependentReader,maxAge int64)error{
	audit,err:=g.nativeCapabilityJournalAuditLocked(ctx,r,p,expected,independent,maxAge)
	if err!=nil{return err}
	return requireCapabilityRetirementEvidenceLocked(ctx,r,expected,g.Runner,target4,target6,audit,func()int64{return g.Clock().Unix()},maxAge)
}
