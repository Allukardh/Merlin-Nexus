package cycle

import (
	"context"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/routeverify"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// CapabilityIndependentEvidence is supplied by a trusted independent reader,
// never derived from the planned journal or matching kernel shape. ScopeComplete
// includes live inventory, native ownership and firewall interaction checks.
// PathSafe covers fresh path/admission proof for the observed side's entire
// managed scope. ContainmentSafe separately covers all contained IPv6 devices.
// The native structural adapter cannot produce independent packet/path proof.
// Booleans are not themselves packet proof.
type CapabilityIndependentEvidence struct {
	JournalFingerprint, ActiveSide string
	BootID, IntentFingerprint, ProfileFingerprint string
	ObservedUnix int64
	ScopeComplete, PathSafe, ContainmentSafe bool
}

type CapabilityIndependentReader func(context.Context,string,string)(CapabilityIndependentEvidence,error)

// ObserveIntegrated is advisory only. It reconstructs the active projection
// from the exact locked journal and obtains kernel and route observations;
// independent evidence remains mandatory. Inactive-side safety is deliberately
// not inferred. This may hold a rollback candidate until separately proven.
// Callbacks must be bounded, read-only and must not acquire the control lock.
func (r CapabilityRecoveryReader) ObserveIntegrated(ctx context.Context, expected string, runner systemio.Runner, target4,target6 string, independent CapabilityIndependentReader, now,maxAge int64)(runtime.CapabilityRecoveryAssessment,error) {
	if runner==nil||independent==nil||ctx==nil { return runtime.CapabilityRecoveryAssessment{},fmt.Errorf("explicit integrated observation inputs required") }
	if err:=ctx.Err();err!=nil { return runtime.CapabilityRecoveryAssessment{},err }
	return r.observeBound(expected,func(j control.CapabilityJournal)(runtime.CapabilityRecoveryObservation,error){
		return observeCapabilityIntegratedLocked(ctx,j,expected,runner,target4,target6,independent)
	},now,maxAge)
}

// Shared read-only observation under the caller's existing control lock.
// This returns observations, not permission to mutate.
func observeCapabilityIntegratedLocked(ctx context.Context,j control.CapabilityJournal,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader)(runtime.CapabilityRecoveryObservation,error){
	if ctx==nil||runner==nil||independent==nil{return runtime.CapabilityRecoveryObservation{},fmt.Errorf("explicit integrated observation inputs required")}
	var zero runtime.CapabilityRecoveryObservation
	k,err:=InspectCapabilityKernel(ctx,runner,j)
	if err!=nil{return zero,err}
	e,err:=runtime.DecodeCapabilityTransition(j.Envelope)
	if err!=nil{return zero,err}
	in:=e.Request.Before
	if k.ActiveSide=="after" {in=e.Request.After}
	p,err:=routing.ProjectCapabilities(in)
	if err!=nil{return zero,err}
	routes,err:=routeverify.VerifyCapabilities(ctx,runner,p,e.Request.LAN.Interface,target4,target6)
	if err!=nil{return zero,err}
	v,err:=independent(ctx,expected,k.ActiveSide)
	if err!=nil{return zero,err}
	if v.JournalFingerprint!=expected||v.ActiveSide!=k.ActiveSide{return zero,fmt.Errorf("independent evidence scope mismatch")}
	// Recheck concrete route and kernel observations after independent
	// evidence collection. No guarantee against transient external changes.
	again,err:=routeverify.VerifyCapabilities(ctx,runner,p,e.Request.LAN.Interface,target4,target6)
	if err!=nil{return zero,err}
	last,err:=InspectCapabilityKernel(ctx,runner,j)
	if err!=nil{return zero,err}
	if !reflect.DeepEqual(routes,again)||!reflect.DeepEqual(k,last){return zero,fmt.Errorf("integrated observation changed")}
	if err=ctx.Err();err!=nil{return zero,err}
	contained:=false
	for _,d:=range routes.Devices{contained=contained||d.ContainmentProofRequired}
	safe:=v.ScopeComplete&&routes.RouteChecksComplete&&v.PathSafe&&(!contained||v.ContainmentSafe)
	o:=runtime.CapabilityRecoveryObservation{
		BootID:v.BootID,IntentFingerprint:v.IntentFingerprint,ProfileFingerprint:v.ProfileFingerprint,
		ObservedUnix:v.ObservedUnix,AuditComplete:v.ScopeComplete,
		Guard4:k.Guard4,Guard6:k.Guard6,Ledger:k.Ledger,Active:k.Active,
		BeforeSafe:k.ActiveSide=="before"&&safe,AfterSafe:k.ActiveSide=="after"&&safe,
	}
	return o,nil
}
