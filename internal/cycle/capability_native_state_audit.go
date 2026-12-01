package cycle

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/routeverify"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// bindCommittedNativeEvidenceLocked shares the actual committed structural
// inspector and forwarded route simulations. The separate trusted reader
// must provide original, independently collected path/containment proof.
// No probe, packet producer or production admission is introduced.
func(g MetadataGate)bindCommittedNativeEvidenceLocked(r CapabilityRecoveryReader,p config.AdaptiveProfile,envelope []byte,target4,target6 string,independent capabilityStateOnlyAudit,maxAge int64)capabilityStateOnlyAudit{
	return func(ctx context.Context,expected,ed string)(capabilityStateOnlyEvidence,error){
		var zero capabilityStateOnlyEvidence
		if ctx==nil||g.Clock==nil||g.Runner==nil||g.Files==nil||independent==nil||maxAge<=0||maxAge>900||
			g.Store.Path==""||r.Committed.Path==""||filepath.Clean(g.Store.Path)!=filepath.Clean(r.Committed.Path)||
			expected==""||ed!=fmt.Sprintf("%x",sha256.Sum256(envelope)){
			return zero,fmt.Errorf("explicit native state-only audit binding required")
		}
		e,err:=runtime.DecodeCapabilityTransition(envelope);if err!=nil{return zero,err}
		if e.Preview.Action!="no_policy_change"||e.Request.Decisions==nil{return zero,fmt.Errorf("not an evaluated state-only envelope")}
		read:=func()([]byte,error){
			if err:=capabilityJournalAbsent(r.Controller.Journal.Path);err!=nil{return nil,err}
			return systemio.ReadStableRegular(g.Store.Path,2<<20,true,false)
		}
		raw,err:=read();if err!=nil{return zero,err}
		st,err:=runtime.DecodeCapabilityRecord(raw);if err!=nil{return zero,err}
		d,err:=runtime.CapabilityRecordDigest(st);if err!=nil||d!=expected{return zero,fmt.Errorf("native committed record changed")}
		id:=e.Request.Binding
		if st.BootID!=id.BootID||st.IntentFingerprint!=id.IntentFingerprint||st.ProfileFingerprint!=id.ProfileFingerprint||
			!reflect.DeepEqual(st.Input,e.Request.Before)||!reflect.DeepEqual(st.LAN,e.Request.LAN)||!reflect.DeepEqual(st.Ledger,e.Request.Prior){
			return zero,fmt.Errorf("native committed policy differs from envelope")
		}
		projection,err:=routing.ProjectCapabilities(st.Input);if err!=nil{return zero,err}
		start:=g.Clock().Unix()
		if start<id.PreparedUnix||start-id.SampleUnix>maxAge{return zero,fmt.Errorf("native state-only sample expired")}
		var v capabilityStateOnlyEvidence
		var firstObserved int64
		last,err:=g.inspectCommittedCapabilityScopeBetweenLocked(ctx,p,st,func(observed int64)error{
			firstObserved=observed
			if observed<start{return fmt.Errorf("native state-only clock regressed")}
			routes,err:=routeverify.VerifyCapabilities(ctx,g.Runner,projection,st.LAN.Interface,target4,target6);if err!=nil{return err}
			if !routes.RouteChecksComplete{return fmt.Errorf("committed route checks incomplete")}
			v,err=independent(ctx,expected,ed);if err!=nil{return err}
			if v.CommittedDigest!=expected||v.EnvelopeDigest!=ed||v.BootID!=st.BootID||v.IntentFingerprint!=st.IntentFingerprint||
				v.ProfileFingerprint!=st.ProfileFingerprint||!v.ScopeComplete||!v.PolicyExact||!v.PathSafe||!v.ContainmentSafe{
				return fmt.Errorf("independent committed proof missing or mismatched")
			}
			again,err:=routeverify.VerifyCapabilities(ctx,g.Runner,projection,st.LAN.Interface,target4,target6);if err!=nil{return err}
			if !reflect.DeepEqual(routes,again){return fmt.Errorf("committed route observation changed")}
			return ctx.Err()
		});if err!=nil{return zero,err}
		actual,err:=read();if err!=nil||!bytes.Equal(actual,raw){return zero,fmt.Errorf("committed evidence changed during native audit")}
		now:=g.Clock().Unix()
		if firstObserved<start||last.ObservedUnix<firstObserved||now<last.ObservedUnix||
			v.BootID!=last.BootID||v.IntentFingerprint!=last.IntentFingerprint||v.ProfileFingerprint!=last.ProfileFingerprint||
			now-start>maxAge||now-id.SampleUnix>maxAge||v.ObservedUnix<id.PreparedUnix||v.ObservedUnix>now||now-v.ObservedUnix>maxAge{
			return zero,fmt.Errorf("native state-only observation changed or expired")
		}
		if err=ctx.Err();err!=nil{return zero,err}
		return v,nil
	}
}

// persistNativeCapabilityCycleStateLocked is the private same-lock
// composition, with one clock for evidence and persistence. The caller
// owns the local plan and holds the existing control lock. A real
// independent producer and operational dispatcher remain unimplemented.
func(g MetadataGate)persistNativeCapabilityCycleStateLocked(ctx context.Context,r CapabilityRecoveryReader,p config.AdaptiveProfile,prior []byte,plan capabilityCyclePlan,target4,target6 string,independent capabilityStateOnlyAudit,maxAge int64,checkpoint func(string)error)(capabilityCycleHistory,error){
	if ctx==nil||g.Clock==nil||independent==nil||g.Store.Path==""||r.Committed.Path==""||filepath.Clean(g.Store.Path)!=filepath.Clean(r.Committed.Path){
		return capabilityCycleHistory{},fmt.Errorf("native state-only store or clock mismatch")
	}
	return persistCapabilityCycleStateLocked(ctx,r,prior,plan,g.bindCommittedNativeEvidenceLocked(r,p,plan.Envelope,target4,target6,independent,maxAge),func()int64{return g.Clock().Unix()},maxAge,checkpoint)
}
