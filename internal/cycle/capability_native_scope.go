package cycle

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"reflect"

	"github.com/Allukardh/Merlin-Nexus/internal/config"
	"github.com/Allukardh/Merlin-Nexus/internal/control"
	"github.com/Allukardh/Merlin-Nexus/internal/discovery"
	"github.com/Allukardh/Merlin-Nexus/internal/doctor"
	"github.com/Allukardh/Merlin-Nexus/internal/firewall"
	"github.com/Allukardh/Merlin-Nexus/internal/inventory"
	"github.com/Allukardh/Merlin-Nexus/internal/preflight"
	"github.com/Allukardh/Merlin-Nexus/internal/routing"
	"github.com/Allukardh/Merlin-Nexus/internal/runtime"
)

// capabilityNativeScope is structural evidence only. The caller holds the
// common lock. No path health, packet observation, admission or mutation.
type capabilityNativeScope struct{
	BootID,IntentFingerprint,ProfileFingerprint string
	ActiveSide string
	ObservedUnix int64
	captureDigest [32]byte
}

// inspectCapabilityNativeScopeLocked uses actual native reads for the
// exact active side, not an inventory copied from the desired envelope.
// In particular a missing WAN IPv6 default is acceptable only when no
// managed row requires WAN IPv6 forwarding. A missing LAN prefix is not.
func(g MetadataGate)inspectCapabilityNativeScopeLocked(ctx context.Context,j control.CapabilityJournal,expected string,p config.AdaptiveProfile,side string)(capabilityNativeScope,error){
	return g.inspectCapabilityNativeScopeBetweenLocked(ctx,j,expected,p,side,nil)
}

// Share the bracketed structural observation with the committed-policy
// path. The journal still supplies its real phase/receipt scope.
func(g MetadataGate)inspectCapabilityNativeScopeBetweenLocked(ctx context.Context,j control.CapabilityJournal,expected string,p config.AdaptiveProfile,side string,between func(int64)error)(capabilityNativeScope,error){
	var zero capabilityNativeScope
	if ctx==nil||g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||expected==""{return zero,fmt.Errorf("incomplete native scope adapters")}
	if err:=ctx.Err();err!=nil{return zero,err}
	d,err:=control.CapabilityJournalFingerprint(j);if err!=nil||d!=expected{return zero,fmt.Errorf("native scope journal mismatch")}
	e,err:=runtime.DecodeCapabilityTransition(j.Envelope);if err!=nil{return zero,err}
	binding:=e.Request.Binding
	in:=e.Request.Before
	switch side{case "before":case "after":in=e.Request.After;default:return zero,fmt.Errorf("unknown native scope side")}
	return g.inspectCapabilityScopeLocked(ctx,p,binding,in,e.Request.LAN,j.UpdatedUnix,side,func()(CapabilityKernelObservation,error){
		return InspectCapabilityKernel(ctx,g.Runner,j)
	},between)
}

// inspectCommittedCapabilityScopeLocked observes the exact committed
// policy, not a fabricated transaction. The caller holds the common
// lock and separately establishes absence of a journal.
func(g MetadataGate)inspectCommittedCapabilityScopeLocked(ctx context.Context,p config.AdaptiveProfile,r runtime.CapabilityRecord)(capabilityNativeScope,error){
	return g.inspectCommittedCapabilityScopeBetweenLocked(ctx,p,r,nil)
}

// Bracket an explicit bounded read-only observation with the same two
// complete scope checks, instead of nesting two double scope reads.
// No evidence is cached across audit calls or persistence boundaries.
func(g MetadataGate)inspectCommittedCapabilityScopeBetweenLocked(ctx context.Context,p config.AdaptiveProfile,r runtime.CapabilityRecord,between func(int64)error)(capabilityNativeScope,error){
	if err:=r.Validate();err!=nil{return capabilityNativeScope{},err}
	return g.inspectCapabilityScopeLocked(ctx,p,runtime.CapabilityBinding{BootID:r.BootID,IntentFingerprint:r.IntentFingerprint,ProfileFingerprint:r.ProfileFingerprint},r.Input,r.LAN,r.CommittedUnix,"committed",func()(CapabilityKernelObservation,error){
		return inspectCommittedCapabilityKernel(ctx,g.Runner,r)
	},between)
}

// Shared native discovery, ownership and stability checks. The kernel
// inspector remains specific to the actual committed or journaled scope.
func(g MetadataGate)inspectCapabilityScopeLocked(ctx context.Context,p config.AdaptiveProfile,binding runtime.CapabilityBinding,in routing.CapabilityInput,expectedLAN firewall.LAN,minUnix int64,side string,inspect func()(CapabilityKernelObservation,error),between func(int64)error)(capabilityNativeScope,error){
	var zero capabilityNativeScope
	if ctx==nil||g.Runner==nil||g.Files==nil||g.Clock==nil||g.Hooks==""||inspect==nil||minUnix<=0{return zero,fmt.Errorf("incomplete native scope adapters")}
	if err:=ctx.Err();err!=nil{return zero,err}
	fp,err:=p.Fingerprint();if err!=nil||fp!=binding.ProfileFingerprint{return zero,fmt.Errorf("native profile mismatch")}
	projection,err:=routing.ProjectCapabilities(in);if err!=nil{return zero,err}
	components,err:=projection.Components();if err!=nil{return zero,err}
	var initialAssignments []routing.Assignment
	initial:=side=="initial_absent"||side=="initial_applying"||side=="initial_after"||side=="initial_rollback"
	if initial {
		for _,row:=range components.Managed { initialAssignments=append(initialAssignments,row.Assignment) }
	}
	needWAN6:=false
	for _,row:=range components.Managed{if row.Destination=="wan"&&row.IPv6==routing.IPv6Forward{needWAN6=true}}
	check:=func()(discovery.Snapshot,CapabilityKernelObservation,error){
		var s discovery.Snapshot
		var k CapabilityKernelObservation
		boot,err:=runtime.BootID(g.Files);if err!=nil{return s,k,err}
		if boot!=binding.BootID{return s,k,runtime.ErrDifferentBoot}
		now:=g.Clock().Unix()
		if now<minUnix{return s,k,fmt.Errorf("native observation predates committed scope")}
		if needWAN6{s=discovery.Read(ctx,g.Runner,g.Files,now)}else{s=discovery.ReadWithoutRequiredWAN6(ctx,g.Runner,g.Files,now)}
		if !s.ObservationComplete||s.IntentFingerprint!=binding.IntentFingerprint||s.Inventory.IntentStatus!=inventory.IntentSelected||!s.LinkInventoryRead||!s.WireGuardInventoryRead||!s.NeighborsRead{return s,k,fmt.Errorf("incomplete or changed native inventory")}
		// Compare exact selected identities and their native base rules.
		if len(s.Inventory.Hosts)!=len(components.Managed){return s,k,fmt.Errorf("native managed scope changed")}
		hosts:=map[string]inventory.Host{}
		for _,h:=range s.Inventory.Hosts{if _,ok:=hosts[h.IPv4];ok{return s,k,fmt.Errorf("duplicate native host")};hosts[h.IPv4]=h}
		lan:=firewall.LAN{Interface:"br0"}
		lan.Local4,err=preflight.ConnectedPrefixes(s.WAN4.Raw,"br0",true);if err!=nil{return s,k,err}
		lan.Local6,err=preflight.ConnectedPrefixes(s.WAN6.Raw,"br0",false);if err!=nil{return s,k,err}
		if len(lan.Local4)==0||len(lan.Local6)==0||!reflect.DeepEqual(lan,expectedLAN){return s,k,fmt.Errorf("native LAN scope changed")}
		links:=map[string]bool{};for _,name:=range s.Links{links[name]=true}
		if initial {
			if !links[lan.Interface]{return s,k,fmt.Errorf("initial LAN link absent")}
			if err=initialInventory(s,binding.IntentFingerprint,initialAssignments,lan);err!=nil{return s,k,err}
		}
		tunnels:=map[string]discovery.Tunnel{};for _,t:=range s.Tunnels{tunnels[t.Name]=t}
		for _,row:=range components.Managed{
			if !initial {
			h,ok:=hosts[row.IP]
			mac,err:=normalizedMAC(h.MAC)
			if !ok||err!=nil||mac!=row.MAC||h.Interface!=row.Base{return s,k,fmt.Errorf("native identity or base changed")}
			if err=exactNativeBase(s.Rules4,row.IP,row.Base);err!=nil{return s,k,err}
			ip,err:=netip.ParseAddr(row.IP);if err!=nil{return s,k,err}
			inside:=false
			for _,v:=range lan.Local4{prefix,err:=netip.ParsePrefix(v);if err!=nil{return s,k,err};inside=inside||prefix.Contains(ip)}
			if !inside{return s,k,fmt.Errorf("native host outside LAN")}
			}
			if row.Destination=="wan"{
				if !s.WAN4.Coverage||s.WAN4.Interface!=row.IPv4Egress||!links[row.IPv4Egress]{return s,k,fmt.Errorf("native WAN4 route changed")}
				if row.IPv6==routing.IPv6Forward&&(!s.WAN6.Coverage||s.WAN6.Interface!=row.IPv6Egress||!links[row.IPv6Egress]){return s,k,fmt.Errorf("native WAN6 route changed")}
			}else{
				t,ok:=tunnels[row.Destination]
				if !ok||!links[row.Destination]||!t.IPv4.Coverage||!t.IPv6.PolicyCoverage()||!t.HandshakeRead{return s,k,fmt.Errorf("native VPN route inventory incomplete")}
			}
		}
		raw,err:=g.Runner.Run(ctx,"cru","l")
		if err!=nil||preflight.LegacyLines(raw){return s,k,fmt.Errorf("legacy cron audit unavailable or conflicting")}
		if len(doctor.LegacyHooks(g.Files,g.Hooks))!=0{return s,k,fmt.Errorf("legacy hook audit unavailable or conflicting")}
		k,err=inspect();if err!=nil{return s,k,err}
		if k.ActiveSide!=side||k.Ledger.Verify(s.Rules4,s.Rules6)!=nil{return s,k,fmt.Errorf("native active scope changed")}
		return s,k,ctx.Err()
	}
	first,k,err:=check();if err!=nil{return zero,err}
	if between!=nil{
		if err=between(first.ObservedAt);err!=nil{return zero,err}
		if err=ctx.Err();err!=nil{return zero,err}
	}
	last,next,err:=check();if err!=nil{return zero,err}
	if last.ObservedAt<first.ObservedAt||!reflect.DeepEqual(k,next){return zero,fmt.Errorf("native kernel or clock changed")}
	// All observed fields other than the collection timestamp must agree.
	first.ObservedAt=last.ObservedAt
	if !reflect.DeepEqual(first,last){return zero,fmt.Errorf("native discovery changed during scope audit")}
	boot,err:=runtime.BootID(g.Files);if err!=nil{return zero,err}
	if boot!=binding.BootID{return zero,runtime.ErrDifferentBoot}
	if err=ctx.Err();err!=nil{return zero,err}
	observed:=last.ObservedAt
	last.ObservedAt=0
	raw,err:=json.Marshal(last);if err!=nil{return zero,err}
	h:=sha256.New()
	h.Write(raw)
	h.Write(next.captureDigest[:])
	var digest [32]byte
	copy(digest[:],h.Sum(nil))
	return capabilityNativeScope{BootID:boot,IntentFingerprint:last.IntentFingerprint,ProfileFingerprint:fp,ActiveSide:side,ObservedUnix:observed,captureDigest:digest},nil
}
