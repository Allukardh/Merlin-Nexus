package cycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/decision"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/health"
	"github.com/Allukardh/Merlin-Nexus/internal/preflight"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// wanFamilyScope correlates diagnostic windows before a transition exists.
// This is not ownership, interface/source identity on the wire, or admission.
type wanFamilyScope struct {
	boot, profile, digest string
	snapshot discovery.Snapshot
}

// The exact native routes, rules, LAN scope, boot and intent participate in
// recovery history. Handshake age and transient neighbor states are not
// themselves WAN identity. Raw route changes conservatively reset history.
func wanFamilyScopeDigest(boot,profile string,s discovery.Snapshot)(string,error){
	if boot==""||profile==""||!s.ObservationComplete||s.IntentFingerprint==""||
		!s.LinkInventoryRead||!s.WAN4.ReadOK||!s.WAN4.Coverage||s.WAN4.Interface==""||!s.WAN6.ReadOK{
		return "",fmt.Errorf("incomplete WAN family scope")
	}
	links:=map[string]bool{}
	for _,name:=range s.Links{links[name]=true}
	if !links["br0"]||!links[s.WAN4.Interface]||s.WAN6.Coverage&&(!links[s.WAN6.Interface]||s.WAN6.Interface==""){
		return "",fmt.Errorf("WAN or LAN link unavailable")
	}
	v4,e:=preflight.ConnectedPrefixes(s.WAN4.Raw,"br0",true)
	if e!=nil||len(v4)==0{return "",fmt.Errorf("missing connected LAN IPv4 scope")}
	v6,e:=preflight.ConnectedPrefixes(s.WAN6.Raw,"br0",false)
	if e!=nil||len(v6)==0{return "",fmt.Errorf("missing connected LAN IPv6 scope")}
	// This fingerprint is correlation only; it cannot establish the actual
	// delegated source prefix or native egress proof of any packet.
	raw,e:=json.Marshal(struct{
		Boot,Profile,Intent,Rules4,Rules6 string
		WAN4,WAN6 discovery.Routes
		LAN4,LAN6 []string
	}{boot,profile,s.IntentFingerprint,s.Rules4,s.Rules6,s.WAN4,s.WAN6,v4,v6})
	if e!=nil{return "",e}
	return fmt.Sprintf("%x",sha256.Sum256(raw)),nil
}

// readWANFamilyScope is passive and usable outside the transaction lock.
// Collection runs between two such observations. It does not run probes.
func(g MetadataGate)readWANFamilyScope(ctx context.Context,p config.AdaptiveProfile)(wanFamilyScope,error){
	var zero wanFamilyScope
	if ctx==nil||g.Runner==nil||g.Files==nil||g.Clock==nil{return zero,fmt.Errorf("explicit WAN scope adapters required")}
	if e:=ctx.Err();e!=nil{return zero,e}
	fp,e:=p.Fingerprint();if e!=nil{return zero,e}
	boot,e:=runtime.BootID(g.Files);if e!=nil{return zero,e}
	at:=g.Clock().Unix();if at<=0{return zero,fmt.Errorf("invalid WAN scope clock")}
	s:=discovery.ReadWithoutRequiredWAN6(ctx,g.Runner,g.Files,at)
	last,e:=runtime.BootID(g.Files);if e!=nil{return zero,e}
	if last!=boot{return zero,runtime.ErrDifferentBoot}
	if g.Clock().Unix()<at{return zero,fmt.Errorf("WAN scope clock regressed")}
	d,e:=wanFamilyScopeDigest(boot,fp,s);if e!=nil{return zero,e}
	if e=ctx.Err();e!=nil{return zero,e}
	return wanFamilyScope{boot:boot,profile:fp,digest:d,snapshot:s},nil
}

// wanIndependentWindow must come from a separately trusted local observer.
// It must witness the intended source and egress, including negative
// observations; ClientIPv6 must represent the delegated LAN path. This
// private seam is not a producer and no external receipt parser exists.
type wanIndependentWindow struct{
	Scope string
	StartedUnix,FinishedUnix int64
	IPv4,IPv6,ClientIPv6 decision.WANFamilyEvidence
}

// assessWANFamilyWindow joins the existing diagnostic freshness gate and
// the single WAN recovery evaluator. Diagnostics cannot self-attest path
// verification. Missing proof remains unknown, conflicting proof cannot
// promote a family, and failed scope/windows reset recovery hysteresis.
// Never creates a transition or releases a guard.
func assessWANFamilyWindow(p config.AdaptiveProfile,policy decision.WANRecoveryPolicy,before,after wanFamilyScope,s health.Sample,proof *wanIndependentWindow,now,lastSample int64,prior decision.WANRecoveryState)(health.WANRouterTCPDiagnostics,decision.WANAssessment,decision.WANRecoveryState,error){
	unknown:=health.WANRouterTCPDiagnostics{IPv4:decision.Unknown,IPv6:decision.Unknown}
	fail:=func(e error)(health.WANRouterTCPDiagnostics,decision.WANAssessment,decision.WANRecoveryState,error){
		a,next:=decision.AssessWAN(policy,now,"",decision.WANObservation{},prior)
		return unknown,a,next,e
	}
	fp,e:=p.Fingerprint();if e!=nil{return fail(e)}
	if before.profile!=fp||after.profile!=fp||before.digest==""||before.digest!=after.digest||
		!reflect.DeepEqual(s.Snapshot,before.snapshot){return fail(fmt.Errorf("WAN measurement scope changed"))}
	for _,v:=range []wanFamilyScope{before,after}{
		d,e:=wanFamilyScopeDigest(v.boot,v.profile,v.snapshot)
		if e!=nil||d!=v.digest{return fail(fmt.Errorf("WAN scope correlation invalid"))}
	}
	d,e:=health.FreshWANRouterTCP(p,s,after.snapshot,now,lastSample,policy.MaxAgeSec)
	if e!=nil{return fail(e)}
	obs:=decision.WANObservation{Scope:after.digest,FinishedUnix:d.FinishedUnix}
	if proof!=nil{
		if proof.Scope!=after.digest||proof.StartedUnix!=s.Result.StartedAt||proof.FinishedUnix!=s.Result.FinishedAt{
			return fail(fmt.Errorf("independent WAN evidence window mismatch"))
		}
		agree:=func(h decision.Health,v decision.WANFamilyEvidence)decision.WANFamilyEvidence{
			if v.PathVerified&&(h==decision.Up||h==decision.Down)&&v.Health==h{return v}
			return decision.WANFamilyEvidence{}
		}
		obs.IPv4=agree(d.IPv4,proof.IPv4)
		obs.IPv6=agree(d.IPv6,proof.IPv6)
		obs.ClientIPv6=proof.ClientIPv6
		// Positive delegated-path recovery is not credible while the
		// observed native IPv6 default coverage is absent.
		if !after.snapshot.WAN6.Coverage&&obs.ClientIPv6.Health==decision.Up{
			obs.ClientIPv6=decision.WANFamilyEvidence{}
		}
	}
	a,next:=decision.AssessWAN(policy,now,after.digest,obs,prior)
	return d,a,next,nil
}
