package cycle

import (
	"bytes"
	"context"
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// persistCapabilityCycleStateLocked binds the volatile history to the
// actual successfully persisted no-policy-change successor. A failed or
// ambiguous write returns no history; callers must not reuse the proposal.
// This is a private composition, no native dispatcher or audit producer.
// The caller holds the same control lock and owns the locally prepared plan.
func persistCapabilityCycleStateLocked(ctx context.Context,r CapabilityRecoveryReader,priorRaw []byte,plan capabilityCyclePlan,audit capabilityStateOnlyAudit,now func()int64,maxAge int64,checkpoint func(string)error)(capabilityCycleHistory,error){
	var zero capabilityCycleHistory
	if ctx==nil||plan.scope==""||len(plan.StateOnlyAfter)==0||len(plan.Selection.Changes)!=0{return zero,fmt.Errorf("explicit local state-only plan required")}
	prior,e:=runtime.DecodeCapabilityRecord(priorRaw);if e!=nil{return zero,e}
	next,e:=runtime.PrepareCapabilityStateOnly(prior,plan.Envelope);if e!=nil{return zero,e}
	want,e:=runtime.EncodeCapabilityRecord(next);if e!=nil{return zero,e}
	if !bytes.Equal(want,plan.StateOnlyAfter){return zero,fmt.Errorf("state-only proposal differs from canonical successor")}
	d,e:=runtime.CapabilityRecordDigest(next);if e!=nil{return zero,e}
	if e=persistCapabilityStateOnlyLocked(ctx,r,priorRaw,plan.Envelope,audit,now,maxAge,checkpoint);e!=nil{return zero,e}
	if e=capabilityJournalAbsent(r.Controller.Journal.Path);e!=nil{return zero,e}
	actual,e:=systemio.ReadStableRegular(r.Committed.Path,2<<20,true,false)
	if e!=nil||!bytes.Equal(actual,want){return zero,fmt.Errorf("committed successor changed after state-only write")}
	if e=ctx.Err();e!=nil{return zero,e}
	return capabilityCycleHistory{recordDigest:d,scope:plan.scope,sample:next.LastSampleUnix,mode:plan.Selection.ComparisonMode,recovery:plan.Recovery},nil
}
