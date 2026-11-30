package cycle

import (
	"context"
	"fmt"

	"github.com/Allukardh/Merlin-Nexus/internal/systemio"
)

// cancelPristineCapabilityJournalLocked handles only the detached
// transaction with no staging receipts and no created objects. Even a
// started receipt without a visible object is not pristine. Incomplete
// or confirmed staging must retain its journal for a separate recovery
// decision. This is an unwired file boundary, not native cancellation.
func cancelPristineCapabilityJournalLocked(ctx context.Context,r CapabilityRecoveryReader,expected string,runner systemio.Runner,target4,target6 string,independent CapabilityIndependentReader,now func()int64,maxAge int64,checkpoint func(string)error)error{
	clock:=&capabilityWriteClock{now:now,maxAge:maxAge}
	j,prior,a,err:=capabilityWriteObservationLocked(ctx,r,expected,runner,target4,target6,independent,clock)
	if err!=nil{return err}
	if j.Phase!="capability_prepare"||len(j.Stages)!=0||len(j.Guards)!=0||len(j.Releases)!=0||len(j.Cleanup)!=0{return fmt.Errorf("cancellation requires pristine preparation")}
	if a.Advice!="verify_detached_cancellation"{return fmt.Errorf("pristine cancellation held: %s",a.Reason)}
	// Kernel inspection in the integrated observation proves all five
	// prospective objects absent, exact old slot active, no guards, no
	// unknown Nexus references and exact prior ledger.
	return removeCapabilityJournalLocked(ctx,r,j,prior,"verify_detached_cancellation",expected,runner,target4,target6,independent,clock,checkpoint)
}
