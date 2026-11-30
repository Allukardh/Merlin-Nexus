package cycle

import (
	"context"
	"fmt"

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
		if independent==nil||maxAge<=0{return zero,fmt.Errorf("explicit independent evidence and freshness required")}
		first,err:=g.inspectCapabilityNativeScopeLocked(ctx,j,expected,p,side)
		if err!=nil{return zero,err}
		v,err:=independent(ctx,expected,side)
		if err!=nil{return zero,err}
		last,err:=g.inspectCapabilityNativeScopeLocked(ctx,j,expected,p,side)
		if err!=nil{return zero,err}
		if last.ObservedUnix<first.ObservedUnix||last.ObservedUnix-first.ObservedUnix>maxAge||first.captureDigest!=last.captureDigest{return zero,fmt.Errorf("native scope changed during independent proof")}
		if v.JournalFingerprint!=expected||v.ActiveSide!=side||v.BootID!=last.BootID||v.IntentFingerprint!=last.IntentFingerprint||v.ProfileFingerprint!=last.ProfileFingerprint{return zero,fmt.Errorf("independent proof differs from actual native scope")}
		now:=g.Clock().Unix()
		if now<last.ObservedUnix||now-first.ObservedUnix>maxAge||v.ObservedUnix<j.UpdatedUnix||v.ObservedUnix>now||now-v.ObservedUnix>maxAge{return zero,fmt.Errorf("independent proof expired or inconsistent")}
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
