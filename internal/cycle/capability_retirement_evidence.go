package cycle

import (
	"context"
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// requireCapabilityRetirementEvidenceLocked is a read-only gate for the
// release and cleanup simulation, not a native mutation API. Reconstruct
// current phase, require the appropriate integrated advice, and recheck
// freshness before returning. The driver must invoke it at each effect
// boundary under the same control lock; no cached authorization.
func requireCapabilityRetirementEvidenceLocked(ctx context.Context,r CapabilityRecoveryReader,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,now func()int64,maxAge int64)error{
	clock:=&capabilityWriteClock{now:now,maxAge:maxAge}
	j,_,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
	if err!=nil{return err}
	want:=""
	switch j.Phase{
	case "capability_persist","capability_release_after":want="verify_after_release"
	case "capability_rollback","capability_release_before":want="verify_before_release"
	case "capability_cleanup_after":want="verify_after_cleanup"
	case "capability_cleanup_before":want="verify_before_cleanup"
	default:return fmt.Errorf("retirement evidence outside release/cleanup phase")
	}
	if a.Advice!=want{return fmt.Errorf("retirement held: %s",a.Reason)}
	if err=clock.recheck();err!=nil{return err}
	return ctx.Err()
}
