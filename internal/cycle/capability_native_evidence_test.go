package cycle

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// Positive fixture uses actual native identity derivation, exact route
// and kernel simulation; independent packet claims remain test-only.
func TestCapabilityNativeIntegratedEvidenceBinding(t *testing.T){
	for _,name:=range []string{"valid","no_scope","no_path","no_containment","no_reader","wrong_identity","wrong_digest","wrong_side","stale","future","native_drift","clock_drift","callback_error"}{
		t.Run(name,func(t *testing.T){
			j,g,p,f,_:=capabilityNativeFixture(t,true)
			j=capabilityAdvancePhase(t,j,"capability_verify")
			j=capabilityAdvancePhase(t,j,"capability_persist")
			r,d,_:=capabilityReaderFixture(t,j,true)
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.10 iif br0"]="1.1.1.1 dev ppp0 table main"
			f.values["ip -4 route get 1.1.1.1 from 192.0.2.11 iif br0"]="1.1.1.1 dev wgc2 table wgc2"
			f.values["ip -6 route get 2606:4700:4700::1111 from 2001:db8:1::11 iif br0 mark 0x20000"]="2606:4700:4700::1111 dev wgc2 table wgc2"
			v:=capabilityAuditEvidence(t,j,d,"after")
			v.ObservedUnix=195
			now:=int64(200)
			g.Clock=func()time.Time{return time.Unix(now,0)}
			switch name{
			case "no_scope":v.ScopeComplete=false
			case "no_path":v.PathSafe=false
			case "no_containment":v.ContainmentSafe=false
			case "wrong_identity":v.IntentFingerprint="wrong"
			case "wrong_digest":v.JournalFingerprint="wrong"
			case "wrong_side":v.ActiveSide="before"
			case "stale":v.ObservedUnix=180
			case "future":v.ObservedUnix=201
			}
			calls:=0
			var ind CapabilityIndependentReader=func(context.Context,string,string)(CapabilityIndependentEvidence,error){
				calls++
				if name=="native_drift"{f.values["ip -4 route show table main"]+="\n198.51.100.0/24 dev ppp0"}
				if name=="clock_drift"{now=211}
				if name=="callback_error"{return v,fmt.Errorf("no independent proof")}
				return v,nil
			}
			if name=="no_reader"{ind=nil}
			got,err:=g.observeCapabilityNative(context.Background(),r,p,d,"1.1.1.1","2606:4700:4700::1111",ind,200,10)
			switch name{
			case "valid":if err!=nil||got.Advice!="verify_after_release"||calls!=1||f.discoveries!=2{t.Fatal(got,err,calls,f.discoveries)}
			case "no_scope","no_path","no_containment":if err!=nil||got.Advice!="hold_for_review"{t.Fatal(got,err)}
			default:if err==nil||got!=(runtime.CapabilityRecoveryAssessment{}){t.Fatal("invalid independent evidence admitted",got,err)}
			}
		})
	}
}
