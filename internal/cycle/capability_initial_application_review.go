package cycle

import (
 "context"
 "fmt"

 "github.com/Allukardh/Merlin-Nexus/internal/config"
 "github.com/Allukardh/Merlin-Nexus/internal/control"
 "github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// A matching observed effect is not a confirmed receipt. This small
// documentary result is bound to the exact original journal and full
// stable native capture; it cannot authorize retry, adoption or rollback.
type initialInterruptedEffect struct{
 Kind,Name string
 Present bool
}

type initialApplicationReview struct{
 JournalFingerprint string
 Scope capabilityNativeScope
 Kernel CapabilityKernelObservation
}

// Read-only recovery boundary for interrupted initial application.
// Both guards must remain exact first, every completed effect must
// match, and only the one started effect may be present or absent.
// Missing/foreign/mixed effects refuse. No new health sample is needed
// to classify an interrupted transaction; no path safety is inferred.
// Caller holds the shared lock. Never wire this to an automatic retry.
func(g MetadataGate)inspectInitialApplicationReviewLocked(ctx context.Context,c control.Controller,p config.AdaptiveProfile,expected string)(initialApplicationReview,error){
 var zero initialApplicationReview
 j,err:=g.readInitialStageJournalLocked(ctx,c,expected);if err!=nil{return zero,err}
 if j.Phase!="capability_initial_rules"&&j.Phase!="capability_initial_attach"{return zero,fmt.Errorf("initial application review requires application phase")}
 var k CapabilityKernelObservation
 scope,err:=g.inspectInitialPreparationModeLocked(ctx,c,p,expected,"",true,&k);if err!=nil{return zero,err}
 if k.Guard4!=runtime.CapabilityGuardAttached||k.Guard6!=runtime.CapabilityGuardAttached{return zero,fmt.Errorf("both initial application guards required")}
 return initialApplicationReview{JournalFingerprint:expected,Scope:scope,Kernel:k},nil
}
